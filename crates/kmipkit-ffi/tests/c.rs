//! The C ABI used from C: compiles the C programs of `tests/c` against the
//! header and the library, with the address and undefined-behaviour
//! sanitizers, and runs them against the fake server of kmipkit's tests on
//! the loopback interface.
//!
//! It also keeps the C of the documentation true (`docs/c-abi.md`, the pages
//! of `docs/c/` and the READMEs of the crate, its examples and
//! `verifications/runners/c`). A block of C in those documents is one of three
//! things:
//!
//! - **A fragment**: any ```` ```c ```` block. It is compiled against the
//!   header with every warning an error
//!   ([`the_examples_of_the_guide_compile`]).
//! - **A program, or a part of one**: a ```` ```c ```` block after the line
//!   `<!-- c-example: path/from/the/root.c -->` is that file to the letter;
//!   with `#name` after the path, it is the lines of the file between
//!   `/* [name] */` and `/* [/name] */`. The files are the examples, which
//!   the Makefile and CI build, and `tests/c/guide.c`, which this file runs
//!   under the sanitizers ([`the_c_shown_is_the_c_of_the_files`]).
//! - **What a program prints**: a ```` ```text ```` block after the line
//!   `<!-- c-output: name -->` is what the program `name` printed when this
//!   file ran it; `guide#part` is what a part of `tests/c/guide.c` printed
//!   ([`the_programs_run_and_print_what_the_guide_shows`]).
//!
//! `KMIPKIT_WRITE_DOCS=1 cargo test -p kmipkit-ffi` writes the last two into
//! the documents instead of failing when they differ.
//!
//! A C compiler (`cc`, or the one `CC` names) is needed. Only on Unix: the
//! programs use POSIX threads.

#![cfg(unix)]

mod build;
#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
#[path = "../../kmipkit/tests/fake/mod.rs"]
mod fake;
#[path = "../../kmipkit/tests/receiver/mod.rs"]
mod receiver;
#[path = "../../kmipkit/tests/returning/mod.rs"]
mod returning;
#[path = "../../kmipkit/tests/servers/mod.rs"]
mod servers;
#[path = "../../kmipkit/tests/watching/mod.rs"]
mod watching;

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use build::{WARNINGS, compile, compiler, leak_detection};
use certificates::Certificates;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::{NotifyRequest, PutRequest};
use kmipkit::spec::{CryptographicAlgorithm, PutFunction, Tag};
use kmipkit::{Client, Version};

/// The root of the repository.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the crate is two directories below the root")
}

/// The documents that show C: the guide, its pages, those of the operations
/// and the READMEs.
fn c_documents() -> Vec<PathBuf> {
    let root = root();
    let mut documents: Vec<PathBuf> = [
        "docs/c-abi.md",
        "crates/kmipkit-ffi/README.md",
        "crates/kmipkit-ffi/examples/README.md",
        "verifications/runners/c/README.md",
    ]
    .iter()
    .map(|document| root.join(document))
    .collect();
    for directory in ["docs/c", "docs/c/operations", "docs/c/operations/server"] {
        let mut pages: Vec<PathBuf> = fs::read_dir(root.join(directory))
            .unwrap_or_else(|error| panic!("{directory} has pages of the guide: {error}"))
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|extension| extension == "md"))
            .collect();
        pages.sort();
        documents.extend(pages);
    }
    documents
}

/// The name of a document from the root, for messages.
fn shown(document: &Path) -> String {
    document
        .strip_prefix(root())
        .unwrap_or(document)
        .display()
        .to_string()
}

/// A fenced block of a document.
struct Block {
    /// The line its fence is on, from 1.
    line: usize,
    /// What the fence says the block is: `c`, `text`, `bash`...
    language: String,
    /// What the line before the fence says of it:
    /// `<!-- kind: argument -->`.
    marker: Option<(String, String)>,
    /// Its lines, without the indentation of the fence.
    body: String,
}

/// `<!-- kind: argument -->`, if the line is that.
fn marker(line: &str) -> Option<(String, String)> {
    let (kind, argument) = line
        .trim()
        .strip_prefix("<!-- ")?
        .strip_suffix(" -->")?
        .split_once(": ")?;
    Some((kind.to_string(), argument.trim().to_string()))
}

fn blocks(text: &str) -> Vec<Block> {
    let mut found = Vec::new();
    let mut open: Option<(usize, Block)> = None;
    let mut before = None;
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        match &mut open {
            Some(_) if trimmed.starts_with("```") => {
                found.push(open.take().expect("a block is open").1);
            }
            Some((fence, block)) => {
                block
                    .body
                    .push_str(line.get((*fence).min(indent)..).unwrap_or(""));
                block.body.push('\n');
            }
            None if trimmed.starts_with("```") => {
                let block = Block {
                    line: index + 1,
                    language: trimmed.trim_start_matches('`').trim().to_string(),
                    marker: before.take(),
                    body: String::new(),
                };
                open = Some((indent, block));
            }
            None => {}
        }
        before = marker(line);
    }
    found
}

/// `text` with the body of every block marked `kind` replaced by what
/// `body` gives for its argument; a block it gives nothing for stays.
fn with_bodies(text: &str, kind: &str, body: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        out.push_str(line);
        out.push('\n');
        let Some((_, argument)) = marker(line).filter(|(found, _)| found == kind) else {
            continue;
        };
        let fence = lines.next().unwrap_or_default();
        assert!(fence.starts_with("```"), "`{line}` is not before a block");
        out.push_str(fence);
        out.push('\n');
        let new = body(&argument);
        out.push_str(new.as_deref().unwrap_or(""));
        for old in lines.by_ref() {
            if old.starts_with("```") {
                out.push_str(old);
                out.push('\n');
                break;
            }
            if new.is_none() {
                out.push_str(old);
                out.push('\n');
            }
        }
    }
    if !text.ends_with('\n') {
        out.pop();
    }
    out
}

/// Whether the documents are to be written instead of checked.
fn writing() -> bool {
    env::var_os("KMIPKIT_WRITE_DOCS").is_some()
}

/// One test at a time reads and writes the documents.
static DOCUMENTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Makes every block marked `kind` say what `body` gives for its argument:
/// fails if one does not, or with `KMIPKIT_WRITE_DOCS` writes it. `same`
/// says whether what a document says is what it should. Returns how many
/// blocks there are.
fn keep_blocks(
    kind: &str,
    language: &str,
    body: &dyn Fn(&str) -> Option<String>,
    same: &dyn Fn(&str, &str) -> bool,
) -> usize {
    let _one = DOCUMENTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut count = 0;
    for document in c_documents() {
        let text = fs::read_to_string(&document).unwrap();
        let mut stale = false;
        for block in blocks(&text) {
            let Some((_, argument)) = block.marker.iter().find(|(found, _)| found == kind) else {
                continue;
            };
            let place = format!("{}:{}", shown(&document), block.line);
            assert_eq!(
                block.language, language,
                "{place}: a `{kind}` block is a ```{language} block"
            );
            let wanted =
                body(argument).unwrap_or_else(|| panic!("{place}: there is no `{argument}`"));
            count += 1;
            if same(&block.body, &wanted) {
                continue;
            }
            assert!(
                writing(),
                "{place}: the block is not `{argument}`; run the tests with \
                 KMIPKIT_WRITE_DOCS=1 to write it.\n--- the document says\n{}--- it should say\n{wanted}",
                block.body
            );
            stale = true;
        }
        if stale {
            fs::write(&document, with_bodies(&text, kind, body)).unwrap();
        }
    }
    count
}

/// The lines of `text` between the line `[name]` and the next line that
/// names a part, or the end.
fn part_of(text: &str, name: &str) -> Option<String> {
    let opens = format!("[{name}]");
    let mut lines = text.lines().skip_while(|line| *line != opens);
    lines.next()?;
    let is_a_name = |line: &str| line.starts_with('[') && line.ends_with(']');
    let mut part = String::new();
    for line in lines.take_while(|line| !is_a_name(line)) {
        part.push_str(line);
        part.push('\n');
    }
    Some(part)
}

/// The file `path` (from the root), or with `#name` after it the lines
/// between `/* [name] */` and `/* [/name] */`, without their indentation.
fn c_of(argument: &str) -> String {
    let (path, region) = match argument.split_once('#') {
        Some((path, region)) => (path, Some(region)),
        None => (argument, None),
    };
    let file =
        fs::read_to_string(root().join(path)).unwrap_or_else(|error| panic!("{path}: {error}"));
    let Some(region) = region else {
        return file;
    };
    let (opens, closes) = (format!("/* [{region}] */"), format!("/* [/{region}] */"));
    let lines: Vec<&str> = file
        .lines()
        .skip_while(|line| line.trim() != opens)
        .skip(1)
        .take_while(|line| line.trim() != closes)
        .collect();
    assert!(!lines.is_empty(), "{path} has no part called `{region}`");
    assert!(
        file.lines().any(|line| line.trim() == closes),
        "{path}: `{region}` is never closed"
    );
    let indent = lines
        .iter()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start().len())
        .min()
        .unwrap_or(0);
    let mut part = String::new();
    for line in lines {
        part.push_str(line.get(indent..).unwrap_or(""));
        part.push('\n');
    }
    part
}

/// A program, or a part of one, that a document shows is what its file
/// says: the examples, which the Makefile and CI build, and
/// `tests/c/guide.c`, which
/// [`the_programs_run_and_print_what_the_guide_shows`] runs.
#[test]
fn the_c_shown_is_the_c_of_the_files() {
    let count = keep_blocks(
        "c-example",
        "c",
        &|argument| Some(c_of(argument)),
        &|said, file| said == file,
    );
    assert!(count >= 10, "the guide shows parts of programs that run");
}

/// What a fragment of the guide takes as given: a connection, a pool,
/// identifiers of objects, options and a place for an error.
const GIVEN: &str = "kmip_client *client, kmip_pool *pool, kmip_async_pool *async_pool, \
    const char *id, const char *key, const char *private_key, const char *public_key, \
    const char *wrapping_key, kmip_options options, kmip_error *error";

/// The C of the guide is C the header accepts: every block of every
/// document is compiled, so that none can show a function that does not
/// exist or a field that was renamed.
///
/// A block that declares functions is compiled as it is; any other is the
/// body of a function that has what the guide takes as given ([`GIVEN`]).
/// The blocks of a document are one file: a name is declared once in it.
#[test]
fn the_examples_of_the_guide_compile() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("c-guide");
    fs::create_dir_all(&directory).unwrap();
    let mut fragments = 0;
    for document in c_documents() {
        let text = fs::read_to_string(&document).unwrap();
        let mut source = String::from(
            "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\
             #include \"kmipkit.h\"\n#include \"kmipkit_agility.h\"\n\n",
        );
        let mut any = false;
        for block in blocks(&text) {
            // A program shown from its file is built with its file.
            let from_a_file = block.marker.iter().any(|(kind, _)| kind == "c-example");
            if block.language != "c" || from_a_file {
                continue;
            }
            any = true;
            fragments += 1;
            // Where the block is, for the compiler's messages.
            source.push_str(&format!(
                "#line {} \"{}\"\n",
                block.line + 1,
                shown(&document)
            ));
            // A function, not a constant: `static const ... = ...;` is a statement.
            let declares = |line: &str| {
                (line.starts_with("static ") && !line.contains('='))
                    || line.starts_with("struct ")
                    || line.starts_with("#include")
            };
            if block.body.lines().any(declares) {
                source.push_str(&block.body);
            } else {
                source.push_str(&format!(
                    "static void block_{}({GIVEN})\n{{\n\
                     (void)client; (void)pool; (void)async_pool; (void)id; (void)key; \
                     (void)private_key; (void)public_key; (void)wrapping_key; (void)options; \
                     (void)error;\n{{\n#line {} \"{}\"\n{}}}\n}}\n",
                    block.line,
                    block.line + 1,
                    shown(&document),
                    block.body
                ));
            }
            source.push('\n');
        }
        if !any {
            continue;
        }
        let name = shown(&document).replace(['/', '.'], "_");
        let path = directory.join(format!("{name}.c"));
        fs::write(&path, source).unwrap();
        let output = Command::new(compiler())
            .args(WARNINGS)
            // The blocks are fragments: nothing calls them.
            .args([
                "-Wno-unused-function",
                "-Wno-unused-variable",
                "-Wno-unused-but-set-variable",
                "-fsyntax-only",
            ])
            .arg("-I")
            .arg(crate_dir.join("include"))
            // The pages of kmipkit-agility's C library (docs/c/agility.md).
            .arg("-I")
            .arg(crate_dir.join("../kmipkit-agility-ffi/include"))
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "the C of {} does not compile ({}):\n{}",
            shown(&document),
            path.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(fragments >= 10, "the guide has its examples in ```c blocks");
}

/// The words between backticks of the documents of the guide.
fn named_in_the_guide() -> std::collections::HashSet<String> {
    let mut named = std::collections::HashSet::new();
    for document in c_documents() {
        let text = fs::read_to_string(&document).unwrap();
        for (index, part) in text.split('`').enumerate() {
            if index % 2 == 1 {
                named.insert(part.to_string());
                // `kmip_options.host`, `options.host = ...`
                for word in part.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                    named.insert(word.to_string());
                }
            }
        }
    }
    named
}

/// The guide is complete: it names every function the header declares,
/// every operation, every status, and every field of the structures a
/// program fills that are not the request of an operation. What is added to
/// the ABI and not to the guide fails here.
#[test]
fn the_guide_names_everything_the_header_declares() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let header = fs::read_to_string(crate_dir.join("include/kmipkit.h")).unwrap();
    let operations = fs::read_to_string(crate_dir.join("include/kmipkit_operations.h")).unwrap();
    let named = named_in_the_guide();
    let mut missing = Vec::new();
    let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_';

    // The functions: a declaration ends in `name(` at the start of a line
    // that is not inside a structure.
    for line in header.lines() {
        if line.starts_with(' ') || line.starts_with('#') || line.starts_with("typedef") {
            continue;
        }
        let Some(before) = line.split('(').next().filter(|_| line.contains('(')) else {
            continue;
        };
        let name: String = before
            .chars()
            .rev()
            .take_while(|c| is_part(*c))
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if name.starts_with("kmip_") && !named.contains(&name) {
            missing.push(name);
        }
    }
    // The types: `typedef struct kmip_item kmip_item;`, `} kmip_bytes;`,
    // `typedef void (*kmip_trace_function)(...)`.
    for line in header.lines() {
        let name = if let Some(function) = line.strip_prefix("typedef ")
            && let Some((_, rest)) = function.split_once("(*")
        {
            rest.split(')').next().unwrap_or("")
        } else if line.starts_with("typedef ") && line.ends_with(';') {
            line.trim_end_matches(';').rsplit(' ').next().unwrap_or("")
        } else if let Some(name) = line.strip_prefix("} ") {
            name.trim_end_matches(';')
        } else {
            continue;
        };
        if !name.ends_with("_list") && !named.contains(name) {
            missing.push(name.to_string());
        }
    }
    // The statuses, and every other constant the header itself defines.
    for line in header.lines() {
        let Some(name) = line.strip_prefix("#define KMIP_") else {
            continue;
        };
        let name = format!("KMIP_{}", name.split([' ', '(']).next().unwrap_or(""));
        if !name.ends_with("_INIT") && !named.contains(&name) {
            missing.push(name);
        }
    }
    // The fields of the structures of the header.
    let mut structure: Option<Vec<String>> = None;
    for line in header.lines() {
        if line.starts_with("typedef struct ") && line.ends_with('{') {
            structure = Some(Vec::new());
        } else if let Some(name) = line.strip_prefix("} ") {
            let name = name.trim_end_matches(';');
            for field in structure.take().unwrap_or_default() {
                // `size` is the _INIT macro's; the lists are all alike.
                if field != "size" && !name.ends_with("_list") && !named.contains(&field) {
                    missing.push(format!("{name}.{field}"));
                }
            }
        } else if let Some(fields) = &mut structure
            && line.ends_with(';')
        {
            // `uint32_t (*on_put)(void *, ...);` or `const char *host;`
            let declared = line.split(")(").next().unwrap_or(line);
            let name: String = declared
                .trim_end_matches(';')
                .chars()
                .rev()
                .take_while(|c| is_part(*c))
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            fields.push(name);
        }
    }
    // The operations: one function each.
    for line in operations.lines() {
        if let Some(rest) = line.strip_prefix("static inline kmip_status ")
            && rest.contains("(kmip_client *client")
        {
            let name = rest.split('(').next().unwrap_or("").to_string();
            if !named.contains(&name) {
                missing.push(name);
            }
        }
    }
    assert!(
        missing.is_empty(),
        "the guide of the C ABI (docs/c-abi.md, docs/c/) does not name: {}",
        missing.join(", ")
    );
}

/// Compiles `source` without linking it, with every warning an error.
fn accepts(compiler: &str, standard: &str, defines: &[&str], source: &str) -> Result<(), String> {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join("c-header");
    fs::create_dir_all(&directory).unwrap();
    let extension = if standard.contains("++") { "cpp" } else { "c" };
    let name = format!(
        "{}-{}.{extension}",
        standard.replace('+', "x"),
        defines.len()
    );
    let path = directory.join(name);
    fs::write(&path, source).unwrap();
    let output = Command::new(compiler)
        .arg(format!("-std={standard}"))
        .args(["-Wall", "-Wextra", "-Wpedantic", "-Werror", "-fsyntax-only"])
        .args(defines)
        .arg("-I")
        .arg(crate_dir.join("include"))
        .arg(&path)
        .output()
        .map_err(|error| format!("cannot run `{compiler}`: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

/// The header is also one a C++ program includes without a warning: the
/// `_INIT` macros, the constants and the functions written in the header.
#[test]
fn the_header_is_accepted_by_a_c_plus_plus_compiler() {
    let compiler = env::var("CXX").unwrap_or_else(|_| "c++".into());
    if Command::new(&compiler).arg("--version").output().is_err() {
        eprintln!("no C++ compiler (`{compiler}`): not checked");
        return;
    }
    // With a macro of <windows.h>, which is the program's again after the header.
    let source = "#define interface struct
#include \"kmipkit.h\"
interface after;

int main()
{
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = \"localhost\";
    kmip_get_request request = KMIP_GET_REQUEST_INIT;
    request.unique_identifier.text = \"a-key\";
    kmip_call call = KMIP_CALL_INIT;
    call.asynchronous = KMIP_ASYNCHRONOUS_INDICATOR_OPTIONAL;
    kmip_naming names = KMIP_NAMING_INIT;
    kmip_client *client = nullptr;
    kmip_error *error = nullptr;
    kmip_get_response response;
    if (kmip_connect(&options, &client, &error) == KMIP_STATUS_OK &&
        kmip_send_with(client, KMIP_OPERATION_GET, &request, &call, &response, &error) ==
            KMIP_STATUS_OK &&
        kmip_get(client, &request, &response, &error) == KMIP_STATUS_OK) {
        kmip_response_free(&response);
    }
    kmip_error_free(error);
    kmip_client_free(client);
    return options.size == sizeof options && request.size == sizeof request &&
                   call.size == sizeof call && names.size == sizeof names
               ? 0
               : 1;
}
";
    for standard in ["c++11", "c++17"] {
        if let Err(errors) = accepts(&compiler, standard, &[], source) {
            panic!("the header is not valid {standard}:\n{errors}");
        }
    }
}

/// A library built without its feature `async` has no asynchronous pool, and
/// without `probe` no probe: with `KMIP_NO_ASYNC` and `KMIP_NO_PROBE` the
/// header declares none of it, and says so if it is used.
#[test]
fn the_header_leaves_out_what_a_build_without_a_feature_lacks() {
    let uses = |name: &str| {
        format!(
            "#include \"kmipkit.h\"

int main(void)
{{
    {name} *handle = NULL;
    {name}_free(handle);
    return 0;
}}
"
        )
    };
    let does_not = "#include \"kmipkit.h\"\n\nint main(void)\n{\n    return 0;\n}\n";
    let compiler = compiler();
    let both = ["-DKMIP_NO_ASYNC", "-DKMIP_NO_PROBE"];
    accepts(&compiler, "c11", &both, does_not).unwrap();
    // Not even the names of its objects: a program may declare its own.
    let own = "#include \"kmipkit.h\"\n\ntypedef int kmip_async_pool;\n\
               typedef int kmip_probe_stop;\ntypedef int kmip_probe_result;\n\n\
               int main(void)\n{\n    return 0;\n}\n";
    accepts(&compiler, "c11", &both, own).unwrap();
    for (handle, without, other) in [
        ("kmip_async_pool", both[0], both[1]),
        ("kmip_probe_result", both[1], both[0]),
    ] {
        accepts(&compiler, "c11", &[], &uses(handle)).unwrap();
        accepts(&compiler, "c11", &[other], &uses(handle)).unwrap();
        let refused = accepts(&compiler, "c11", &[without], &uses(handle));
        assert!(
            refused.is_err(),
            "{handle} is still declared with {without}"
        );
    }
}

/// The servers of the tests and the files a C program is told of them with.
struct Ground {
    /// The server of KMIP 2.1 over TLS.
    server: servers::Server,
    /// The one that also speaks KMIP 3.0, over HTTPS.
    https_port: u16,
    /// The one that answers each JSON or XML request with the request.
    echo_port: u16,
    /// The one that answers every request with a message that cannot be
    /// read.
    unreadable_port: u16,
    /// The one whose answers name another object than their request did.
    other_identifier: servers::Server,
    /// The one whose name is only in the Common Name of its certificate.
    common_name: servers::Server,
    /// The one that answers a byte at a time, 20 ms apart.
    trickling_port: u16,
    /// The one that posts to the listener of the program what cannot be read, or
    /// what comes after the header of a balancer, or comes back and offers a TLS session.
    posting_port: u16,
    /// The one that gives TLS sessions.
    sessions_port: u16,
    /// Those that answer *Query* as Cosmian KMS 5.30.0, Cosmian KMS 5.31.0
    /// and the product of the example profile, Example KMS 1.2.0.
    identified: [servers::Server; 3],
    certificates: Certificates,
    directory: PathBuf,
}

impl Ground {
    /// Starts the servers and writes the certificates in a directory of
    /// the tests called `name`.
    fn new(name: &str) -> Ground {
        let certificates = Certificates::new();
        let server = servers::serve(&certificates, 0);
        let (https_port, _requests) =
            servers::serve_https(&certificates, servers::Reply::KeepAlive);
        let echo_port = servers::serve_echo(&certificates);
        let unreadable_port = servers::serve_unreadable(&certificates);
        let other_identifier = servers::serve_other_identifier(&certificates);
        let common_name = servers::serve(&certificates.with_only_a_common_name(), 0);
        let trickling_port =
            servers::serve_trickling(&certificates, std::time::Duration::from_millis(20));
        let identified = [
            ("cosmian", "Cosmian KMS", "5.30.0"),
            ("cosmian", "Cosmian KMS", "5.31.0"),
            ("example", "Example KMS", "1.2.0"),
        ]
        .map(|(vendor, name, version)| {
            let server = servers::serve(&certificates, 0);
            server.state.lock().unwrap().identity(vendor, name, version);
            server
        });
        // `<port> <what>` on a connection, and what `servers::post_to` gives back, or
        // `returning::come_back`.
        let asked = TcpListener::bind("127.0.0.1:0").unwrap();
        let posting_port = asked.local_addr().unwrap().port();
        let sessions =
            servers::serve_with_sessions(&certificates, openssl::ssl::SslVersion::TLS1_3);
        let sessions_port = sessions.port;
        let its = certificates.clone();
        std::thread::spawn(move || {
            for stream in asked.incoming() {
                let mut stream = BufReader::new(stream.unwrap());
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                let (port, what) = line.trim_end().split_once(' ').unwrap();
                let port = port.parse().unwrap();
                let answers = if returning::SESSIONS.contains(&what) {
                    returning::come_back(&its, port, what)
                } else if what == "resumed" {
                    sessions
                        .resumed
                        .load(std::sync::atomic::Ordering::SeqCst)
                        .to_string()
                } else {
                    servers::post_to(&its, port, what)
                };
                stream.get_mut().write_all(answers.as_bytes()).unwrap();
            }
        });
        let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        fs::create_dir_all(&directory).unwrap();
        let write = |name: &str, contents: Vec<u8>| {
            fs::write(directory.join(name), contents).unwrap();
        };
        write("ca.pem", certificates.authority.certificate_pem());
        write("client.pem", certificates.client.certificate_pem());
        write("client.key", certificates.client.key_pem());
        let other =
            certificates::identity(servers::OTHER_CLIENT, Some(&certificates.authority), None);
        write("other.pem", other.certificate_pem());
        write("other.key", other.key_pem());
        write(
            "client-encrypted.key",
            certificates.client.encrypted_key_pem(),
        );
        write("server.pem", certificates.server.certificate_pem());
        let authority = &certificates.authority;
        write("ca.crl", authority.revocation_list(&[], 7));
        write(
            "revoked.crl",
            authority.revocation_list(&[&certificates.server], 7),
        );
        write("server.key", certificates.server.key_pem());
        write(
            "server-encrypted.key",
            certificates.server.encrypted_key_pem(),
        );
        Ground {
            server,
            https_port,
            echo_port,
            unreadable_port,
            other_identifier,
            common_name,
            trickling_port,
            posting_port,
            sessions_port,
            identified,
            certificates,
            directory,
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.directory.join(name)
    }

    /// How many objects the server holds: none, after a program that
    /// destroyed what it created.
    fn stored(&self) -> usize {
        self.server.state.lock().unwrap().stored()
    }

    /// Compiles `tests/c/<name>.c` and runs it with the environment
    /// `abi.c` documents. A leak is a failure too, where the sanitizer can
    /// see them.
    fn run_test_program(&self, name: &str) -> String {
        self.run_test_program_with(name, &[])
    }

    /// The same, with more variables, and without those of the library's
    /// logs unless they are among them.
    fn run_test_program_with(&self, name: &str, more: &[(&str, String)]) -> String {
        self.run_test_program_full(name, more).0
    }

    /// The same, giving what the program printed on its standard output
    /// and on its standard error.
    fn run_test_program_full(&self, name: &str, more: &[(&str, String)]) -> (String, String) {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/c/{name}.c"));
        let program = self.directory.join(name);
        compile(&source, &program, &[]);
        let output = Command::new(&program)
            .env_remove("KMIPKIT_LOG")
            .env_remove("KMIPKIT_LOG_FILE")
            .env("KMIP_TEST_PORT", self.server.port.to_string())
            .env("KMIP_TEST_HTTPS_PORT", self.https_port.to_string())
            .env("KMIP_TEST_ECHO_PORT", self.echo_port.to_string())
            .env(
                "KMIP_TEST_UNREADABLE_PORT",
                self.unreadable_port.to_string(),
            )
            .env(
                "KMIP_TEST_OTHER_IDENTIFIER_PORT",
                self.other_identifier.port.to_string(),
            )
            .env(
                "KMIP_TEST_COMMON_NAME_PORT",
                self.common_name.port.to_string(),
            )
            .env("KMIP_TEST_TRICKLING_PORT", self.trickling_port.to_string())
            .env("KMIP_TEST_POSTING_PORT", self.posting_port.to_string())
            .env("KMIP_TEST_SESSIONS_PORT", self.sessions_port.to_string())
            .env("KMIP_TEST_OTHER_CERT", self.file("other.pem"))
            .env("KMIP_TEST_OTHER_KEY", self.file("other.key"))
            .env(
                "KMIP_TEST_COSMIAN_PORT",
                self.identified[0].port.to_string(),
            )
            .env(
                "KMIP_TEST_COSMIAN_NEXT_PORT",
                self.identified[1].port.to_string(),
            )
            .env(
                "KMIP_TEST_EXAMPLE_PORT",
                self.identified[2].port.to_string(),
            )
            .env(
                "KMIP_TEST_PROFILE_FILE",
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../kmipkit/tests/profile-files/example-kms.yaml"),
            )
            .env("KMIP_TEST_CA", self.file("ca.pem"))
            .env("KMIP_TEST_CRL", self.file("ca.crl"))
            .env("KMIP_TEST_REVOKED_CRL", self.file("revoked.crl"))
            .env("KMIP_TEST_CERT", self.file("client.pem"))
            .env("KMIP_TEST_KEY", self.file("client.key"))
            .env("KMIP_TEST_SERVER_CERT", self.file("server.pem"))
            .env("KMIP_TEST_SERVER_KEY", self.file("server.key"))
            .env("KMIP_TEST_ENCRYPTED_KEY", self.file("client-encrypted.key"))
            .env(
                "KMIP_TEST_ENCRYPTED_SERVER_KEY",
                self.file("server-encrypted.key"),
            )
            .env("KMIP_TEST_KEY_PASSPHRASE", certificates::KEY_PASSPHRASE)
            .envs(more.iter().map(|(name, value)| (*name, value)))
            .env("ASAN_OPTIONS", leak_detection())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name}.c failed ({}):\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        (
            String::from_utf8(output.stdout).unwrap(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// Compiles an example as its Makefile does, with the sanitizers too.
    fn example(&self, name: &str) -> PathBuf {
        let source = root().join(format!("crates/kmipkit-ffi/examples/{name}.c"));
        let program = self.directory.join(name);
        compile(&source, &program, &["-Wsign-conversion"]);
        program
    }

    /// Runs an example against the server, as its README says to, and
    /// gives what it printed.
    fn run_example(&self, name: &str) -> String {
        self.run_example_with(name, &[])
    }

    /// The same, with more variables: `profiles` is given the HTTPS server
    /// as its second server.
    fn run_example_with(&self, name: &str, more: &[(&str, String)]) -> String {
        let output = self.example_output(name, more);
        assert!(
            output.status.success(),
            "{name}.c failed ({}):\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    /// The same, whether it ends well or not.
    fn example_output(&self, name: &str, more: &[(&str, String)]) -> Output {
        Command::new(self.example(name))
            .env("KMIP_HOST", "localhost")
            .env("KMIP_PORT", self.server.port.to_string())
            .env("KMIP_CA", self.file("ca.pem"))
            .env("KMIP_CERT", self.file("client.pem"))
            .env("KMIP_KEY", self.file("client.key"))
            .env_remove("KMIP_TRACE")
            .env_remove("KMIP_PROFILE")
            .env_remove("KMIP_CONNECTION")
            .envs(more.iter().map(|(name, value)| (*name, value)))
            .env("ASAN_OPTIONS", leak_detection())
            .output()
            .unwrap()
    }

    /// Runs the listener of the examples, sends it a *Put* and a *Notify*
    /// as a server would, and gives what it printed.
    fn run_listener(&self) -> String {
        let mut listener = Command::new(self.example("listener"))
            .env("KMIP_LISTEN", "127.0.0.1:0")
            // The certificate of the tests that is for `localhost`.
            .env("KMIP_CERT", self.file("server.pem"))
            .env("KMIP_KEY", self.file("server.key"))
            .env("KMIP_CA", self.file("ca.pem"))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(listener.stdout.take().unwrap()).lines();
        let mut printed = String::new();
        let mut next = |printed: &mut String| {
            let line = lines.next().expect("the listener says more").unwrap();
            printed.push_str(&line);
            printed.push('\n');
            line
        };
        // The system gives it a port, which it says.
        let first = next(&mut printed);
        let port = first
            .strip_prefix("listening on 127.0.0.1:0 (port ")
            .and_then(|rest| rest.strip_suffix(')'))
            .and_then(|port| port.parse().ok())
            .unwrap_or_else(|| panic!("{first}"));

        // The server's side: this library's own client, which is what a
        // server that sends requests is for as long as it does.
        let mut server = Client::builder("localhost")
            .port(port)
            .tls(self.certificates.config())
            .version(Version::V2_1)
            .connect()
            .unwrap();
        server
            .send(&PutRequest::new(
                "key-1",
                PutFunction::New,
                ManagedObject::SymmetricKey(KeyBlock::raw(
                    vec![7; 32],
                    CryptographicAlgorithm::Aes,
                    256,
                )),
            ))
            .unwrap();
        server
            .send(&NotifyRequest::new("key-1").with(|made| {
                made.attributes = Some(vec![Attribute::CryptographicLength(256)]);
                made.deleted_attributes = vec![Tag::Name.into()];
            }))
            .unwrap();
        drop(server);
        while !next(&mut printed).starts_with("the connection ended") {}
        // It listens until it is stopped.
        listener.kill().unwrap();
        listener.wait().unwrap();
        printed
    }
}

/// `text` with every number of four digits or more (a port, the number of
/// a process) as `#`: what differs from one run to the next.
fn without_numbers(text: &str) -> String {
    let mut out = String::new();
    let mut digits = String::new();
    for c in text.chars().chain(['\n']) {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        out.push_str(if digits.len() >= 4 { "#" } else { &digits });
        digits.clear();
        out.push(c);
    }
    out.pop();
    out
}

#[test]
fn the_abi_works_from_a_c_program() {
    let ground = Ground::new("c-abi");
    ground.run_test_program("abi");
    // Everything the program created it destroyed.
    assert_eq!(ground.stored(), 0);
    // The requests it gave without a place for their answer never arrived.
    let received = &ground.server.state.lock().unwrap().received;
    assert!(!received.is_empty());
    let never_sent = received
        .iter()
        .flat_map(|message| &message.batch_items)
        .filter(|item| {
            item.payload
                .iter()
                .any(|field| has_text(field, "abi-never-sent"))
        })
        .count();
    assert_eq!(
        never_sent, 0,
        "a request refused before sending reached the server"
    );
}

/// Envelope encryption from C (`tests/c/envelope.c`), and its example,
/// against a server whose Encrypt and Decrypt authenticate their additional
/// data.
#[test]
fn envelope_encryption_works_from_c() {
    let ground = Ground::new("c-envelope");
    ground.server.state.lock().unwrap().authenticates = true;
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/envelope/vectors");
    let of_vectors = servers::serve_envelope_vectors(&ground.certificates);
    let printed = ground.run_test_program_with(
        "envelope",
        &[
            ("KMIP_TEST_VECTORS", vectors.display().to_string()),
            (
                "KMIP_TEST_CASES",
                root().join("tests/common/cases.txt").display().to_string(),
            ),
            ("KMIP_TEST_ENVELOPE_PORT", of_vectors.port.to_string()),
        ],
    );
    assert_eq!(printed, "ok\n");
    let example = ground.run_example("envelope");
    assert!(
        example.contains("opened: ES91 2100 0418 4502 0005 1332"),
        "{example}"
    );
    assert!(
        example.contains("with suite 2: 29 bytes open too"),
        "{example}"
    );
    assert!(
        example.contains("with another context: INTEGRITY"),
        "{example}"
    );
    assert!(
        example.contains("rewrap_files: 2 rewrapped, 0 failed"),
        "{example}"
    );
    assert!(
        example.contains("again: 0 rewrapped, 2 already done")
            && example.contains("100 values sealed and opened with 2 calls to the KMS"),
        "{example}"
    );
}

/// The common tests that are here and not in the program of what they are of
/// (`tests/c/common_cases.c`).
#[test]
fn the_common_tests_pass_from_c() {
    let ground = Ground::new("c-common");
    let server = servers::serve_signing_tokens(&ground.certificates);
    let printed = ground.run_test_program_with(
        "common_cases",
        &[
            ("KMIP_TEST_PORT", server.port.to_string()),
            (
                "KMIP_TEST_CASES",
                root().join("tests/common/cases.txt").display().to_string(),
            ),
            (
                "KMIP_TEST_JWT",
                root().join("docs/jwt").display().to_string(),
            ),
            (
                "KMIP_TEST_VENDOR",
                root().join("vendors/example.yaml").display().to_string(),
            ),
        ],
    );
    assert_eq!(printed, "ok\n");
}

/// More of them (`tests/c/common_rest.c`), with servers that say what they saw.
#[test]
fn the_rest_of_the_common_tests_pass_from_c() {
    let ground = Ground::new("c-common-rest");
    let certificates = &ground.certificates;
    let watched: Vec<(&str, watching::Watched)> = [
        "loose",
        "given",
        "given",
        "other-identifier",
        "unreadable",
        "loses-2",
        "loses-2",
        "closes-2",
        "closes-2",
        "loses-1",
        "loses-1",
        "loses-1",
        "loses-1",
    ]
    .into_iter()
    .map(|how| {
        (
            how,
            watching::watch(certificates, watching::How::named(how)),
        )
    })
    .collect();
    let watch: Vec<String> = (watched.iter())
        .map(|(how, server)| format!("{how}={}", server.port))
        .collect();
    let envelope = servers::serve_envelope_vectors(certificates);
    let moves = fake::moving::Moves::ExportAndImport;
    let (source, target) = servers::serve_transfer(certificates, moves);
    let printed = ground.run_test_program_with(
        "common_rest",
        &[
            (
                "KMIP_TEST_CASES",
                root().join("tests/common/cases.txt").display().to_string(),
            ),
            ("KMIP_TEST_FOLDER", ground.directory.display().to_string()),
            ("KMIP_TEST_WATCH", watch.join(" ")),
            ("KMIP_TEST_ENVELOPE_PORT", envelope.port.to_string()),
            (
                "KMIP_TEST_TRANSFER_PORTS",
                format!("{} {}", source.port, target.port),
            ),
        ],
    );
    assert_eq!(printed, "ok\n");
}

/// Those of a purge (`tests/c/common_purge.c`), with two servers of each of its scripts.
#[test]
fn the_common_tests_of_a_purge_pass_from_c() {
    scripts_from_c("common_purge", &["3.0"; 1], |script| {
        script == "3.0" || script.starts_with("3.0,")
    });
}

/// Those of rotating a key (`tests/c/common_rotate.c`), with two servers of each of its
/// scripts.
#[test]
fn the_common_tests_of_a_rotation_pass_from_c() {
    // One more for each of what is refused, and of what is wrong.
    let more = [&["rotates"; 7][..], &["rotates,ZeroByte"]].concat();
    scripts_from_c("common_rotate", &more, |script| {
        script.starts_with("rotates")
    });
}

/// Runs `program` with two servers of each script of the common tests that is `its`, and of
/// each of `more`.
fn scripts_from_c(program: &str, more: &[&str], its: impl Fn(&str) -> bool) {
    let ground = Ground::new(&format!("c-{}", program.replace('_', "-")));
    let list = root().join("tests/common/cases.txt");
    let text = fs::read_to_string(&list).unwrap();
    let scripts: Vec<String> = (text.lines())
        .filter_map(|line| line.strip_prefix("data ")?.split(' ').next())
        .filter(|script| its(script))
        .chain(more.iter().copied())
        .flat_map(|script| [script; 2])
        .map(|script| {
            let line = fake::line::Line::script(script);
            let port = servers::serve_line(&ground.certificates, &line);
            format!("{script}={port}")
        })
        .collect();
    let printed = ground.run_test_program_with(
        program,
        &[
            ("KMIP_TEST_CASES", list.display().to_string()),
            ("KMIP_TEST_SCRIPTS", scripts.join(" ")),
        ],
    );
    assert_eq!(printed, "ok\n");
}

/// Those of the calls that programs use most (`tests/c/common_shortcuts.c`), with
/// servers for each of their words.
#[test]
fn the_common_tests_of_the_shortcuts_pass_from_c() {
    // As many of `plain` as cases and lines use, and two of the rest.
    let words = [
        "plain",
        "no-iv",
        "no-tag",
        "half-tag",
        "no-data",
        "in-clear",
        "another-key",
        "another-way",
        "another-algorithm",
        "one-alone",
        "none-given",
        "safe",
        "not-safe",
        "profile",
        "safe,3.0",
    ];
    let count = |words: &str| if words == "plain" { 24 } else { 2 };
    let servers = words.map(|words| (words, count(words)));
    shortcuts_from_c("common_shortcuts", &servers, &[]);
}

/// Those of post-quantum keys (`tests/c/common_post_quantum.c`), without those of a
/// server that makes them if this machine cannot have it.
#[test]
fn the_common_tests_of_post_quantum_keys_pass_from_c() {
    let mut servers = vec![
        ("plain", 8),
        ("3.0", 8),
        ("drops-protection", 1),
        ("refuses-protection", 1),
        ("another-type", 1),
        ("3.0,short-seed", 1),
    ];
    let mut more = Vec::new();
    if fake::post_quantum::available() {
        servers.push(("post-quantum", 32));
        more.push(("KMIP_TEST_POST_QUANTUM", "1".to_string()));
    }
    shortcuts_from_c("common_post_quantum", &servers, &more);
}

/// Runs a program of C with as many servers of each word as it is said.
fn shortcuts_from_c(program: &str, servers: &[(&str, usize)], more: &[(&str, String)]) {
    let ground = Ground::new(&format!("c-{program}"));
    let list = root().join("tests/common/cases.txt");
    let started: Vec<(&str, servers::Server)> = (servers.iter())
        .flat_map(|(words, count)| (0..*count).map(move |_| *words))
        .map(|words| {
            let server = servers::serve(&ground.certificates, 0);
            *server.state.lock().unwrap() = fake::daily::server(words);
            (words, server)
        })
        .collect();
    let ports: Vec<String> = (started.iter())
        .map(|(words, server)| format!("{words}={}", server.port))
        .collect();
    let mut environment = vec![
        ("KMIP_TEST_CASES", list.display().to_string()),
        ("KMIP_TEST_SHORTCUTS", ports.join(" ")),
    ];
    environment.extend_from_slice(more);
    let printed = ground.run_test_program_with(program, &environment);
    assert_eq!(printed, "ok\n");
}

/// Those of the calls of several requests (`tests/c/common_waiting.c`), with a server
/// for each script of the list, as many times as it is there.
#[test]
fn the_common_tests_of_waiting_pass_from_c() {
    let ground = Ground::new("c-common-waiting");
    let list = root().join("tests/common/cases.txt");
    let public = ground.file("wrapping-key.pem");
    let key = &fake::wrapping::CLOUD_KEY;
    fs::write(&public, key.public_key_to_pem().unwrap()).unwrap();
    let text = fs::read_to_string(&list).unwrap();
    // One for the client, the pool and the asynchronous pool of each line.
    let lines: Vec<(&str, fake::line::Line, u16)> = (text.lines())
        .filter_map(|line| line.strip_prefix("data ")?.split(' ').next())
        .filter(|script| script.contains(':') && script.starts_with(char::is_uppercase))
        .chain(["Create:Defers:0,Poll:Silent"])
        .flat_map(|script| [script; 3])
        .map(|script| {
            let line = fake::line::Line::script(script);
            let port = servers::serve_line(&ground.certificates, &line);
            (script, line, port)
        })
        .collect();
    let scripts: Vec<String> = (lines.iter())
        .map(|(script, _, port)| format!("{script}={port}"))
        .collect();
    let marked = fake::line::Line::script("Create:LostAfter,Create:LostAfter,Create:LostAfter");
    let marked_port = servers::serve_line(&ground.certificates, &marked);
    let printed = ground.run_test_program_with(
        "common_waiting",
        &[
            ("KMIP_TEST_CASES", list.display().to_string()),
            ("KMIP_TEST_WRAPPING_KEY", public.display().to_string()),
            ("KMIP_TEST_SCRIPTS", scripts.join(" ")),
            ("KMIP_TEST_MARKED_PORT", marked_port.to_string()),
        ],
    );
    // The ports of those that waited in the first cases, whose Polls the list says.
    let polls = |name: &str, field: usize| -> Vec<usize> {
        let mut lines = text.lines();
        assert!(lines.any(|line| line.strip_prefix("case ") == Some(name)));
        (lines.take_while(|line| !line.starts_with("case ")))
            .filter_map(|line| line.strip_prefix("data ")?.split(' ').nth(field))
            .flat_map(|polls| [polls.parse().unwrap(); 3])
            .collect()
    };
    let mut printed: Vec<&str> = printed.lines().collect();
    assert_eq!(printed.pop(), Some("ok"));
    let sent: Vec<usize> = printed
        .iter()
        .map(|port| {
            let of = |line: &&(&str, fake::line::Line, u16)| line.2.to_string() == **port;
            lines
                .iter()
                .find(of)
                .unwrap()
                .1
                .sent(kmipkit::spec::Operation::Poll)
        })
        .collect();
    let [answer, _, lost, zero @ ..] = &sent.chunks(3).collect::<Vec<_>>()[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(*answer, polls("wait_gives_the_answer", 1));
    assert_eq!(*lost, polls("wait_says_a_lost_answer", 2));
    assert!(zero.concat().iter().all(|polls| *polls == 1), "{sent:?}");
    // Each of the two marked once, and the one that is not, again.
    assert_eq!(marked.sent(kmipkit::spec::Operation::Create), 4);
}

/// Those of data in parts (`tests/c/common_parts.c`), with a server for each script.
#[test]
fn the_common_tests_of_parts_pass_from_c() {
    let ground = Ground::new("c-common-parts");
    let list = root().join("tests/common/cases.txt");
    let text = fs::read_to_string(&list).unwrap();
    // Two for each line: that of nothing uses both.
    let lines: Vec<(&str, fake::line::Line, u16)> = (text.lines())
        .filter_map(|line| line.strip_prefix("data ")?.split(' ').next())
        .filter(|script| script.starts_with("Streams"))
        .flat_map(|script| [script; 2])
        // Not a common case: only here is the text of a part that had gone read.
        .chain(["Streams,Hash:Silent"])
        .map(|script| {
            let line = fake::line::Line::script(script);
            let port = servers::serve_line(&ground.certificates, &line);
            (script, line, port)
        })
        .collect();
    let scripts: Vec<String> = (lines.iter())
        .map(|(script, _, port)| format!("{script}={port}"))
        .collect();
    let printed = ground.run_test_program_with(
        "common_parts",
        &[
            ("KMIP_TEST_CASES", list.display().to_string()),
            ("KMIP_TEST_SCRIPTS", scripts.join(" ")),
        ],
    );
    let mut printed: Vec<&str> = printed.lines().collect();
    assert_eq!(printed.pop(), Some("ok"));
    // Those that say how many: one *Hash* each, or none.
    let mut looked = 0;
    for said in printed {
        let (case, port) = said.split_once(' ').unwrap();
        if ["nothing", "closed", "cancelled", "not_added"].contains(&case) {
            let of = |line: &&(&str, fake::line::Line, u16)| line.2.to_string() == port;
            let line = &lines.iter().find(of).unwrap().1;
            let sent = usize::from(case != "not_added");
            assert_eq!(line.sent(kmipkit::spec::Operation::Hash), sent, "{said}");
            looked += 1;
        }
    }
    assert_eq!(looked, 6);
}

/// Those of an AES key from a KEM (`tests/c/common_kem.c`), with a server for each script.
#[test]
fn the_common_tests_of_a_kem_key_pass_from_c() {
    use kmipkit::spec::Operation;

    let ground = Ground::new("c-common-kem");
    let list = root().join("tests/common/cases.txt");
    let text = fs::read_to_string(&list).unwrap();
    let of_a_kem = text
        .lines()
        .skip_while(|line| !line.starts_with("case kem_key_"))
        .take_while(|line| !line.starts_with("case ") || line.starts_with("case kem_key_"));
    // The program takes the first of a script, and the three first differ in their bits.
    let mut lines: Vec<(&str, fake::line::Line, u16)> = Vec::new();
    for script in of_a_kem.filter_map(|line| line.strip_prefix("data ")?.split(' ').next()) {
        if !lines.iter().any(|(known, ..)| *known == script) {
            let line = fake::line::Line::script(script);
            let port = servers::serve_line(&ground.certificates, &line);
            lines.push((script, line, port));
        }
    }
    let scripts: Vec<String> = (lines.iter())
        .map(|(script, _, port)| format!("{script}={port}"))
        .collect();
    let printed = ground.run_test_program_with(
        "common_kem",
        &[
            ("KMIP_TEST_CASES", list.display().to_string()),
            ("KMIP_TEST_SCRIPTS", scripts.join(" ")),
        ],
    );
    assert_eq!(printed.lines().last(), Some("ok"));
    // The three of "KEM", on both sides, with a client and without blocking: and nothing for
    // what is refused, which uses it too. And the three of fixed bytes, that only receive.
    let (_, line, _) = lines.iter().find(|(script, ..)| *script == "KEM").unwrap();
    let sent = [
        Operation::Encapsulate,
        Operation::Decapsulate,
        Operation::Destroy,
    ];
    assert_eq!(sent.map(|operation| line.sent(operation)), [6, 9, 15]);
    let (_, line, _) = lines
        .iter()
        .find(|(script, ..)| *script == "Streams")
        .unwrap();
    assert_eq!(sent.map(|operation| line.sent(operation)), [0, 0, 0]);
}

/// A transport of the program whose pool is freed while a client, data in parts or a call
/// of it is still there (`tests/c/held_transport.c`).
#[test]
fn a_transport_is_closed_with_its_pool() {
    let ground = Ground::new("c-held-transport");
    assert_eq!(ground.run_test_program("held_transport").trim(), "ok");
}

/// Data in parts (`tests/c/parts.c`), and each order of freeing it and its client.
#[test]
fn data_goes_in_parts_from_c() {
    let ground = Ground::new("c-parts");
    let server = servers::serve(&ground.certificates, 0);
    {
        let mut state = server.state.lock().unwrap();
        (state.computes, state.hashes, state.streams) = (true, true, true);
    }
    let file = ground.file("data");
    fs::write(&file, [7; 100]).unwrap();
    let printed = ground.run_test_program_with(
        "parts",
        &[
            ("KMIP_TEST_PARTS_PORT", server.port.to_string()),
            ("KMIP_TEST_PARTS_FILE", file.display().to_string()),
        ],
    );
    let digest: String = (openssl::sha::sha256(&[7; 100]).iter())
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(printed, digest);
}

/// Every operation with every field, in every form of a call (`tests/c/operations.c`).
#[test]
fn every_operation_is_written_and_read_from_c() {
    let ground = Ground::new("c-operations");
    let port = servers::serve_operations(&ground.certificates);
    let lists = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let printed = ground.run_test_program_with(
        "operations",
        &[
            ("KMIP_TEST_PORT", port.to_string()),
            ("KMIP_TEST_LISTS", lists.display().to_string()),
            (
                "KMIP_TEST_CASES",
                lists
                    .join("../../../tests/common/cases.txt")
                    .display()
                    .to_string(),
            ),
        ],
    );
    assert_eq!(printed, "ok\n");
}

/// Every structure of KMIP with every field (`tests/c/types.c`), and a wrapped key that is
/// registered and given back.
#[test]
fn every_structure_is_written_and_read_from_c() {
    let ground = Ground::new("c-types");
    ground.server.state.lock().unwrap().versions =
        vec![Version::V2_0, Version::V2_1, Version::V3_0];
    let lists = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let printed =
        ground.run_test_program_with("types", &[("KMIP_TEST_LISTS", lists.display().to_string())]);
    assert_eq!(printed, "ok\n");
    assert_eq!(ground.stored(), 0);
}

/// Tokens signed from C (`tests/c/jws.c`) and by its example, which josekit
/// verifies with the JWK Set alone.
#[test]
fn tokens_signed_from_c_are_verified_by_another_library() {
    let ground = Ground::new("c-jws");
    let server = servers::serve_signing_tokens(&ground.certificates);
    let port = server.port.to_string();
    let printed = ground.run_test_program_with("jws", &[("KMIP_TEST_PORT", port.clone())]);
    let mut algorithms = Vec::new();
    for line in printed.lines() {
        let [algorithm, jwks, token] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{line}");
        };
        algorithms.push(algorithm);
        assert_eq!(
            receiver::subject(jwks, token).as_deref(),
            Some("ana"),
            "{line}"
        );
    }
    algorithms.dedup();
    let all = "ES256 ES384 ES512 EdDSA RS256 RS384 RS512 PS256 PS384 PS512";
    assert_eq!(algorithms.join(" "), all);

    let before = server.state.lock().unwrap().stored();
    let printed = ground.run_example_with("jwt", &[("KMIP_PORT", port)]);
    let value = |line: &str| line.split_once(": ").unwrap().1.to_string();
    let lines: Vec<&str> = printed.lines().collect();
    assert_eq!(lines[0], "signs with ES256");
    let [first, ana, both, luis, last] = [1, 2, 3, 4, 5].map(|at| value(lines[at]));
    for (jwks, token, subject) in [
        (&first, &ana, Some("ana")),
        (&first, &luis, None),
        (&both, &ana, Some("ana")),
        (&both, &luis, Some("luis")),
        (&last, &luis, Some("luis")),
        (&last, &ana, None),
    ] {
        assert_eq!(receiver::subject(jwks, token).as_deref(), subject);
    }
    assert_eq!(server.state.lock().unwrap().stored(), before);
}

/// A key of the KMS that signs for other libraries, from C
/// (`tests/c/signing.c`) and in its example: OpenSSL verifies what it signs.
#[test]
fn what_a_key_of_the_kms_signs_from_c_is_verified_by_openssl() {
    let ground = Ground::new("c-signing");
    let server = servers::serve_signing_tokens(&ground.certificates);
    let port = server.port.to_string();
    let printed = ground.run_test_program_with("signing", &[("KMIP_TEST_PORT", port.clone())]);
    let hex = |text: &str| -> Vec<u8> {
        let byte = |at| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
        (0..text.len()).step_by(2).map(byte).collect()
    };
    for line in printed.lines() {
        let [hash, padding, public, signature] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{line}");
        };
        let (public, signature) = (hex(public), hex(signature));
        assert!(
            receiver::verifies(hash, padding, &public, b"message", &signature),
            "{line}"
        );
    }
    // Five kinds with three hashes and a digest, and Ed25519.
    assert_eq!(printed.lines().count(), 5 * 4 + 1);
    assert_eq!(server.state.lock().unwrap().digests_signed, 5);

    let before = server.state.lock().unwrap().stored();
    let printed = ground.run_example_with("signing_key", &[("KMIP_PORT", port)]);
    let (pem, signature) = printed.split_once("-----END PUBLIC KEY-----").unwrap();
    let pem = format!("{pem}-----END PUBLIC KEY-----\n");
    let public = openssl::pkey::PKey::public_key_from_pem(pem.as_bytes()).unwrap();
    let public = public.public_key_to_der().unwrap();
    let signature: String = signature.split_whitespace().collect();
    let signature = openssl::base64::decode_block(&signature).unwrap();
    assert!(receiver::verifies(
        "SHA-256", "other", &public, b"hello", &signature
    ));
    assert_eq!(server.state.lock().unwrap().stored(), before);
}

/// The library's logs from C: what the environment turns on, where it
/// says, with a value it refuses in one line; and what a program sets with
/// `kmip_log_set`, which wins (`tests/c/logs.c`).
#[test]
fn the_logs_reach_c_from_the_environment_and_from_code() {
    let ground = Ground::new("c-logs");
    let file = ground.file("kmipkit.log");
    let _ = fs::remove_file(&file);

    // Debug, to a file.
    let printed = ground.run_test_program_with(
        "logs",
        &[
            ("KMIPKIT_LOG", "debug".into()),
            ("KMIPKIT_LOG_FILE", file.display().to_string()),
        ],
    );
    assert!(printed.starts_with("level at start: 4\n"), "{printed}");
    let written = fs::read_to_string(&file).unwrap();
    assert!(
        written.contains(" INFO  kmipkit::client: conn="),
        "{written}"
    );
    assert!(written.contains("connected to localhost:"), "{written}");
    assert!(
        written.contains(" DEBUG kmipkit::client: conn="),
        "{written}"
    );
    assert!(written.contains("KMIP server: Get refused"), "{written}");
    // Not more detailed than told, and nothing of what the program then
    // took over (its connections are `logs-thread`...), nor a secret.
    assert!(!written.contains(" TRACE "), "{written}");
    assert!(
        !written.contains("a-password-that-must-not-leak"),
        "{written}"
    );
    assert!(
        !written.contains("PLAINTEXT-THAT-MUST-NOT-LEAK"),
        "{written}"
    );
    let lines = written.lines().count();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "only its owner reads the file");
    }
    // Appended to, never truncated.
    ground.run_test_program_with(
        "logs",
        &[
            ("KMIPKIT_LOG", "info".into()),
            ("KMIPKIT_LOG_FILE", file.display().to_string()),
        ],
    );
    assert!(fs::read_to_string(&file).unwrap().lines().count() > lines);

    // A value that is not a level: one line on the standard error, and off.
    let (printed, errors) = ground.run_test_program_full("logs", &[("KMIPKIT_LOG", "loud".into())]);
    assert!(printed.starts_with("level at start: 0\n"), "{printed}");
    let warnings: Vec<&str> = errors
        .lines()
        .filter(|line| line.contains("KMIPKit"))
        .collect();
    assert_eq!(warnings.len(), 1, "{errors}");
    assert!(
        warnings[0].contains("KMIPKIT_LOG=\"loud\" is not a level"),
        "{errors}"
    );

    // Nothing set: off.
    let printed = ground.run_test_program_with("logs", &[]);
    assert!(printed.starts_with("level at start: 0\n"), "{printed}");
}

/// Whether `item`, or an item in it, is the text `text`.
fn has_text(item: &kmipkit::ttlv::Ttlv, text: &str) -> bool {
    use kmipkit::ttlv::Value;
    match &item.value {
        Value::TextString(value) => value == text,
        Value::Structure(items) => items.iter().any(|item| has_text(item, text)),
        _ => false,
    }
}

/// What the guide shows running, runs, and prints what the guide says it
/// prints (the ```` ```text ```` blocks after `<!-- c-output: name -->`).
///
/// - `tests/c/guide.c`: its parts are what the guide shows of memory, of
///   errors and of everything else it can show against the server of the
///   tests ([`the_c_shown_is_the_c_of_the_files`]). Under the sanitizers:
///   what the guide says can be freed, is; what it says lives, lives; and
///   nothing leaks. `guide#name` is what its part `name` printed.
/// - The examples that need no more than the server of the tests has
///   (*Create*, *Get*, *Destroy*, *Discover Versions*): `quickstart`, the
///   first request of the guide, `batch`, and `profiles`, whose second
///   server is the HTTPS one, in JSON.
/// - `listener`, which is sent a *Put* and a *Notify* by this library's
///   own client.
#[test]
fn the_programs_run_and_print_what_the_guide_shows() {
    let ground = Ground::new("c-guide-run");
    let guide = ground.run_test_program_with(
        "guide",
        &[(
            "KMIP_TEST_VENDOR",
            root().join("vendors/example.yaml").display().to_string(),
        )],
    );
    assert_eq!(ground.stored(), 0, "guide.c left objects behind");

    let printed = |name: &str| {
        // A server of its own for each: the first object of each is `fake-1`.
        let ground = Ground::new(&format!("c-example-{name}"));
        let printed = match name {
            "listener" => ground.run_listener(),
            "profiles" => ground.run_example_with(
                name,
                &[
                    ("KMIP_PROFILE_PORT", ground.https_port.to_string()),
                    ("KMIP_PROFILE_HTTPS", "1".to_string()),
                ],
            ),
            _ => ground.run_example(name),
        };
        assert_eq!(ground.stored(), 0, "{name} left objects behind");
        printed
    };
    let programs = ["quickstart", "batch", "reencrypt", "profiles", "listener"]
        .map(|name| (name, printed(name)));
    let count = keep_blocks(
        "c-output",
        "text",
        &|name| match name.split_once('#') {
            Some(("guide", part)) => part_of(&guide, part),
            _ => programs
                .iter()
                .find(|(program, _)| *program == name)
                .map(|(_, printed)| printed.clone()),
        },
        &|said, real| without_numbers(said) == without_numbers(real),
    );
    assert!(count >= 5, "the guide shows what the examples print");
}

/// The server says "success" and gives no IV and no tag: the example stops,
/// and its key does not stay in the server.
#[test]
fn an_example_that_stops_leaves_no_key() {
    let ground = Ground::new("c-example-stops");
    let output = ground.example_output("encrypt", &[]);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("did not return the ciphertext, an IV"),
        "{error}"
    );
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert_eq!(ground.stored(), 0);
}

/// `post_quantum.c`, under the sanitizers, against the server that does
/// ML-DSA and ML-KEM for real: what `docs/post-quantum.md` shows, which the
/// examples of every language print.
#[test]
fn the_example_of_post_quantum_keys_prints_what_the_page_shows() {
    let ground = Ground::new("c-example-post-quantum");
    let Some(server) = servers::serve_post_quantum(&ground.certificates) else {
        let why = "SKIPPED: the program openssl has no ML-DSA nor ML-KEM (it needs 3.5)\n";
        std::io::stderr().write_all(why.as_bytes()).unwrap();
        return;
    };
    let printed =
        ground.run_example_with("post_quantum", &[("KMIP_PORT", server.port.to_string())]);
    let page = fs::read_to_string(root().join("docs/post-quantum.md")).unwrap();
    let page = page.replace("\r\n", "\n");
    let (_, shown) = page
        .split_once("<!-- output: post_quantum -->\n```text\n")
        .expect("the page shows what the example prints");
    assert_eq!(
        printed.replace("\r\n", "\n"),
        shown.split_once("```").unwrap().0
    );
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}

#[test]
fn the_parts_of_a_document_are_found() {
    let text = "a\n<!-- c-example: x/y.c#part -->\n```c\nold();\n```\n\
                b\n  ```c\n  int a;\n  ```\n<!-- c-output: y -->\n```text\n1\n```\n";
    let found = blocks(text);
    assert_eq!(found.len(), 3);
    assert_eq!(
        found[0].marker,
        Some(("c-example".into(), "x/y.c#part".into()))
    );
    assert_eq!(
        (found[1].language.as_str(), found[1].body.as_str()),
        ("c", "int a;\n")
    );
    assert_eq!(found[1].marker, None);
    assert_eq!(found[2].marker, Some(("c-output".into(), "y".into())));
    let written = with_bodies(text, "c-example", &|_| Some("new();\n".to_string()));
    assert_eq!(written, text.replace("old();", "new();"));
    assert_eq!(with_bodies(text, "c-example", &|_| None), text);
    assert_eq!(
        part_of("[a]\n1\n[b]\n2\n3\n", "b").as_deref(),
        Some("2\n3\n")
    );
    assert_eq!(part_of("[a]\n1\n", "b"), None);
    assert_eq!(
        without_numbers("port 40312, 32 bytes, KMIP 2.1, pid 12345"),
        "port #, 32 bytes, KMIP 2.1, pid #"
    );
}

/// The function that a program copies to read a secret of its configuration
/// (`examples/config_secret.h`), from `tests/c/config_secret.c` and in its
/// example.
#[test]
fn a_secret_of_the_configuration_is_read_from_c() {
    let ground = Ground::new("c-config-secret");
    let profile = [("KMIP_PROFILE", "Cosmian KMS 5.30.0".to_string())];
    assert_eq!(
        ground.run_example_with("config_secret", &profile),
        "a password of 13 characters\nwithout the secret, the program would not start\n"
    );
    assert_eq!(ground.stored(), 0);
    ground.server.state.lock().unwrap().repeats_names = true; // for "two"
    assert_eq!(
        ground.run_test_program("config_secret"),
        "contraseña\n\
         name=empty: it is empty\n\
         name=binary: it is not text in UTF-8\n\
         name=two: the KMS has 2 objects with that name\n\
         name=none: the KMS has 0 objects with that name\n\
         name=revoked: it was revoked or destroyed\n\
         name=key: it is not a Secret Data\n"
    );
    ground.server.state.lock().unwrap().longest_page = 1;
    let alone = [("KMIP_TEST_FIRST_ALONE", "1".to_string())];
    assert_eq!(
        ground.run_test_program_with("config_secret", &alone),
        "name=two: the KMS has 2 objects with that name\n"
    );
    ground.server.state.lock().unwrap().garbles = vec![Tag::State];
    let garbled = [("KMIP_TEST_GARBLED", "1".to_string())];
    assert_eq!(
        ground.run_test_program_with("config_secret", &garbled),
        "name=good: its state cannot be read\n"
    );
}

/// A key of the KMS wrapped for each cloud, from C (`tests/c/byok.c`) and in its
/// example: OpenSSL opens it as the cloud does.
#[test]
fn a_key_wrapped_from_c_is_opened_as_each_cloud_does() {
    let ground = Ground::new("c-byok");
    let public = ground.file("wrapping-key.pem");
    let key = &fake::wrapping::CLOUD_KEY;
    fs::write(&public, key.public_key_to_pem().unwrap()).unwrap();
    let public = public.to_str().unwrap().to_string();
    let refusing = servers::serve(&ground.certificates, 0);
    refusing.state.lock().unwrap().wraps = fake::wrapping::Wraps::OnlyWithAes;
    let printed = ground.run_test_program_with(
        "byok",
        &[
            ("KMIP_TEST_WRAPPING_KEY", public.clone()),
            ("KMIP_TEST_REFUSING_PORT", refusing.port.to_string()),
        ],
    );
    let state = ground.server.state.lock().unwrap();
    let mut clouds = Vec::new();
    for line in printed.lines() {
        let [cloud, id, wrapped] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{line}");
        };
        let byte = |at| u8::from_str_radix(&wrapped[at..at + 2], 16).unwrap();
        let wrapped: Vec<u8> = (0..wrapped.len()).step_by(2).map(byte).collect();
        assert!(state.cloud_opens(cloud, id, &wrapped), "{line}");
        clouds.push(cloud);
    }
    assert_eq!(clouds, ["aws", "azure", "google"]);
    // Only the key that was wrapped is left in each.
    assert_eq!(state.stored(), 1);
    assert_eq!(refusing.state.lock().unwrap().stored(), 1);
    drop(state);

    let printed = ground.run_example_with("byok", &[("WRAPPING_KEY", public)]);
    assert_eq!(printed, "wrote 384 bytes for AWS KMS\n");
    let written = fs::read(ground.file("wrapping-key.pem.wrapped")).unwrap();
    assert_eq!(written.len(), 384);
}

/// The key of a tape: the example makes one, and finds it by what the tape says.
#[test]
fn the_key_of_a_tape_is_found_from_c() {
    let ground = Ground::new("c-tape");
    let printed = ground.run_example("tape");
    assert!(
        printed.contains("found the key of the tape: 256 bits"),
        "{printed}"
    );
    assert_eq!(ground.stored(), 0);
}

/// The objects of a server moved to another, from C (`tests/c/transfer.c`), with
/// each of the two ways, and the example.
#[test]
fn the_objects_of_a_server_are_moved_from_c() {
    let mut ground = Ground::new("c-transfer");
    for (way, moves) in [
        ("import", fake::moving::Moves::ExportAndImport),
        ("register", fake::moving::Moves::GetAndRegister),
    ] {
        let (source, target) = servers::serve_transfer(&ground.certificates, moves);
        ground.server = source;
        let journal = ground.file("old.journal");
        let _ = fs::remove_file(&journal);
        let journal = journal.to_str().unwrap().to_string();
        let target_port = target.port.to_string();
        ground.run_test_program_with(
            "transfer",
            &[
                ("KMIP_TEST_TARGET_PORT", target_port.clone()),
                ("KMIP_TEST_JOURNAL", journal),
                ("KMIP_TEST_WAY", way.into()),
            ],
        );
        // The wrapping key, and the one of the two that may leave the source.
        assert_eq!(target.state.lock().unwrap().stored(), 2);

        let printed = ground.run_example_with(
            "transfer",
            &[
                ("KMIP_TARGET_PORT", target_port),
                ("KMIP_WRAPPING_KEY", "kek-source".into()),
                ("KMIP_TARGET_WRAPPING_KEY", "kek-target".into()),
            ],
        );
        assert!(printed.contains("1 would move"), "{printed}");
        assert!(printed.contains("1 moved"), "{printed}");
        assert_eq!(target.state.lock().unwrap().stored(), 2);
    }
}
