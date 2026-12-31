//! Keeps the Rust examples of the documentation true.
//!
//! **Fragments.** The guides in `docs/` and the READMEs show fragments, not
//! programs: they use a `client` or a `tls` they do not declare, because a
//! reader does not need to be shown that again. A fragment that stops
//! compiling when the library changes is a lie nobody notices, so this
//! copies every fragment into `crates/kmipkit/tests/doc_examples.rs`, each
//! in a function of its own that declares the names the fragment takes for
//! granted. The file is built with the rest of the tests; `--check` fails
//! when it no longer says what the documentation says.
//!
//! The functions are never called: they only have to compile. A fragment
//! that uses `.await` is put in an `async fn`; any other, in a plain `fn`.
//!
//! A block opened with ```` ```rust,ignore ```` is left out. Use it only for
//! what cannot compile by nature (pseudocode), and say why next to it.
//!
//! **Whole programs.** A document that shows one of the programs of
//! `crates/kmipkit/examples/` says so in the line before the block:
//!
//! ````text
//! <!-- example: crates/kmipkit/examples/quickstart.rs -->
//! ```rust
//! ...
//! ```
//! ````
//!
//! The block is then the file, to the letter: this writes it from the file,
//! and `--check` fails when the two differ. Such a block is not copied as a
//! fragment; cargo builds the program itself, with the other examples.
//!
//! **Every call.** `docs/rust/operations.md` lists the call of every
//! operation. `--check` fails when a method of `Client` that starts a call
//! (`crates/kmipkit/src/client/calls/`) is not in it.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Where the examples are written, from the root of the repository.
const OUTPUT: &str = "crates/kmipkit/tests/doc_examples.rs";

/// The names a fragment may use without declaring them, and what each is.
/// A name is declared in the function of a fragment only when the fragment
/// mentions it; a fragment that declares the name itself shadows this.
const GIVEN: [(&str, &str); 31] = [
    ("tls", "let tls: TlsConfig = todo!();"),
    ("client", "let mut client: Client = todo!();"),
    ("pool", "let pool: kmipkit::client::Pool = todo!();"),
    ("host", "let host: &str = todo!();"),
    ("id", "let id: kmipkit::protocol::Identifier = todo!();"),
    ("key", "let key: kmipkit::protocol::Identifier = todo!();"),
    (
        "public_key",
        "let public_key: kmipkit::protocol::Identifier = todo!();",
    ),
    (
        "private_key",
        "let private_key: kmipkit::protocol::Identifier = todo!();",
    ),
    (
        "wrapping_key",
        "let wrapping_key: kmipkit::protocol::Identifier = todo!();",
    ),
    (
        "certificate",
        "let certificate: kmipkit::protocol::Identifier = todo!();",
    ),
    (
        "old_key",
        "let old_key: kmipkit::protocol::Identifier = todo!();",
    ),
    (
        "new_key",
        "let new_key: kmipkit::protocol::Identifier = todo!();",
    ),
    ("certificate_pem", "let certificate_pem: Vec<u8> = todo!();"),
    ("key_pem", "let key_pem: Vec<u8> = todo!();"),
    ("data", "let data: Vec<u8> = todo!();"),
    ("ciphertext", "let ciphertext: Vec<u8> = todo!();"),
    ("signature", "let signature: Vec<u8> = todo!();"),
    ("iv", "let iv: Vec<u8> = todo!();"),
    ("tag", "let tag: Vec<u8> = todo!();"),
    (
        "correlation_value",
        "let correlation_value: Vec<u8> = todo!();",
    ),
    ("fields", "let fields: Vec<Ttlv> = todo!();"),
    ("item", "let item: Ttlv = todo!();"),
    (
        "parameters",
        "let parameters: kmipkit::protocol::attributes::CryptographicDomainParameters = todo!();",
    ),
    (
        "object",
        "let object: kmipkit::protocol::objects::ManagedObject = todo!();",
    ),
    ("error", "let error: kmipkit::Error = todo!();"),
    (
        "reason",
        "let reason: kmipkit::protocol::attributes::RevocationReason = todo!();",
    ),
    (
        "rights",
        "let rights: kmipkit::protocol::operations::Rights = todo!();",
    ),
    (
        "ticket",
        "let ticket: kmipkit::protocol::credential::Ticket = todo!();",
    ),
    ("handler", "let mut handler = AnyHandler;"),
    ("new_handler", "let new_handler = || AnyHandler;"),
    (
        "listener",
        "let listener: kmipkit::transport::listener::Listener = todo!();",
    ),
];

/// What every fragment may name without a `use`: a `use` in the fragment
/// shadows these.
const PRELUDE: &str = "\
mod given {
    pub use kmipkit::Client;
    pub use kmipkit::client::Retry;
    pub use kmipkit::spec::ItemType;
    pub use kmipkit::transport::tls::TlsConfig;
    pub use kmipkit::ttlv::Ttlv;
    pub use kmipkit::vendors::cosmian;

    /// The `handler` a fragment takes for granted.
    pub struct AnyHandler;

    impl kmipkit::s2c::Handler for AnyHandler {
        fn on_put(
            &mut self,
            _: kmipkit::protocol::operations::PutRequest,
        ) -> Result<(), kmipkit::s2c::Refusal> {
            Ok(())
        }

        fn on_notify(
            &mut self,
            _: kmipkit::protocol::operations::NotifyRequest,
        ) -> Result<(), kmipkit::s2c::Refusal> {
            Ok(())
        }
    }
}
";

/// The documents outside `docs/` whose examples are kept too, from the root
/// of the repository.
const DOCUMENTS: [&str; 3] = [
    "README.md",
    "crates/kmipkit/README.md",
    "crates/kmipkit/examples/README.md",
];

/// The line that says the block after it is a program of the examples:
/// `<!-- example: path/from/the/root.rs -->`.
const EMBEDDED: (&str, &str) = ("<!-- example: ", " -->");

/// The document that lists the call of every operation, and the files that
/// declare those calls.
const CALLS_DOCUMENT: &str = "docs/rust/operations.md";
const CALLS_SOURCE: &str = "crates/kmipkit/src/client/calls";

/// Writes the examples, or with `check` fails if the file is out of date.
pub(crate) fn run(root: &Path, check: bool) -> Result<(), String> {
    let mut sources: Vec<PathBuf> = DOCUMENTS
        .iter()
        .map(|document| root.join(document))
        .filter(|path| path.exists())
        .collect();
    sources.extend(markdown_files(&root.join("docs"))?);

    let embedded = embed_programs(root, &sources, check)?;
    undocumented_calls(root)?;

    let mut out = String::from(
        "//! The Rust examples of the README and of `docs/`, so that they compile.\n\
         //!\n\
         //! Generated by `cargo xtask doc-examples`; do not edit. Change the\n\
         //! documentation and run it again. Nothing here is ever called.\n\
         \n\
         #![cfg(all(feature = \"tokio\", feature = \"profile-files\"))]\n\
         #![allow(warnings, clippy::all)]\n\
         \n",
    );
    out.push_str(PRELUDE);
    let mut count = 0;
    for path in &sources {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let shown = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string()
            .replace('\\', "/");
        // Numbered, not named after their line: changing the prose around
        // an example does not change this file.
        for (index, (_, body)) in fragments(&text).iter().enumerate() {
            write_example(&mut out, &shown, index + 1, body);
            count += 1;
        }
    }

    let path = root.join(OUTPUT);
    if check {
        let current = fs::read_to_string(&path).unwrap_or_default();
        if current.replace("\r\n", "\n") != out {
            return Err(format!(
                "{OUTPUT} is not what the documentation says; run `cargo xtask doc-examples`"
            ));
        }
        println!("doc-examples: {count} examples are up to date; programs shown whole: {embedded}");
    } else {
        fs::write(&path, out).map_err(|e| format!("{}: {e}", path.display()))?;
        println!(
            "doc-examples: wrote {count} examples to {OUTPUT}; programs shown whole: {embedded}"
        );
    }
    Ok(())
}

/// Makes every block that shows a program of the examples say what the
/// program's file says, or with `check` fails if one does not. Returns how
/// many there are.
fn embed_programs(root: &Path, sources: &[PathBuf], check: bool) -> Result<usize, String> {
    let mut count = 0;
    for path in sources {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let text = text.replace("\r\n", "\n");
        let (current, programs) = with_programs(&text, &|program| {
            // A slip in a path must not copy another file into the page.
            let example = program.ends_with(".rs")
                && program.contains("/examples/")
                && !program.starts_with('/')
                && !program.split('/').any(|part| part == "..");
            if !example {
                return Err(format!(
                    "{}: {program} is not a .rs file of an examples/ directory",
                    path.display()
                ));
            }
            fs::read_to_string(root.join(program))
                .map(|code| code.replace("\r\n", "\n"))
                .map_err(|e| format!("{}: {program}: {e}", path.display()))
        })?;
        count += programs;
        if current == text {
            continue;
        }
        if check {
            return Err(format!(
                "{} shows a program that is not what its file says; run `cargo xtask doc-examples`",
                path.display()
            ));
        }
        fs::write(path, current).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(count)
}

/// The path a line names as the program of the block after it, if it is
/// that kind of line.
fn program_named(line: &str) -> Option<&str> {
    line.trim()
        .strip_prefix(EMBEDDED.0)?
        .strip_suffix(EMBEDDED.1)
        .map(str::trim)
}

/// `text` with every block that shows a program replaced by what `read`
/// returns for it, and how many such blocks there are.
fn with_programs(
    text: &str,
    read: &dyn Fn(&str) -> Result<String, String>,
) -> Result<(String, usize), String> {
    let mut out = String::with_capacity(text.len());
    let mut count = 0;
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        out.push_str(line);
        out.push('\n');
        let Some(program) = program_named(line) else {
            continue;
        };
        let fence = lines.next().unwrap_or_default();
        if fence.trim() != "```rust" {
            return Err(format!(
                "`{}` must be followed by a ```rust block",
                line.trim()
            ));
        }
        out.push_str(fence);
        out.push('\n');
        let code = read(program)?;
        out.push_str(&code);
        if !code.ends_with('\n') {
            out.push('\n');
        }
        // What the block said until now goes.
        let mut closed = false;
        for old in lines.by_ref() {
            if old.trim_start().starts_with("```") {
                out.push_str(old);
                out.push('\n');
                closed = true;
                break;
            }
        }
        if !closed {
            return Err(format!("the block of `{program}` is never closed"));
        }
        count += 1;
    }
    if !text.ends_with('\n') {
        out.pop();
    }
    Ok((out, count))
}

/// Fails if a method of `Client` that starts a call is not in the document
/// that lists them all: an operation nobody can find is not there.
fn undocumented_calls(root: &Path) -> Result<(), String> {
    let document = root.join(CALLS_DOCUMENT);
    let Ok(listed) = fs::read_to_string(&document) else {
        // A tree without the guide has nothing to keep complete.
        return Ok(());
    };
    let directory = root.join(CALLS_SOURCE);
    let mut files: Vec<PathBuf> = fs::read_dir(&directory)
        .map_err(|e| format!("{}: {e}", directory.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        // What it has is of the parts of a call, and not of the client.
        .filter(|path| !path.ends_with("parts.rs"))
        .collect();
    files.sort();
    let mut missing = Vec::new();
    for file in files {
        let source = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        for call in calls(&source) {
            if !listed.contains(&format!("client.{call}(")) {
                missing.push(call);
            }
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{CALLS_DOCUMENT} does not list these calls of `Client`: {}",
            missing.join(", ")
        ))
    }
}

/// The methods of `Client` that a source file of `client/calls` declares:
/// the public functions that take `&mut self`, and the lines of
/// `calls_on_one_object!` (`destroy => DestroyRequest,`).
fn calls(source: &str) -> Vec<String> {
    let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut found = Vec::new();
    for (at, _) in source.match_indices("pub fn ") {
        let rest = &source[at + "pub fn ".len()..];
        let name: String = rest.chars().take_while(|c| is_part(*c)).collect();
        let after = rest[name.len()..].trim_start_matches(|c: char| c != '(');
        let arguments = after.trim_start_matches('(').trim_start();
        // `$method` is the macro's own pattern, not a method.
        if !name.is_empty() && arguments.starts_with("&mut self") {
            found.push(name);
        }
    }
    for line in source.lines() {
        if let Some((name, request)) = line.trim().split_once(" => ")
            && !name.is_empty()
            && name.chars().all(is_part)
            && request.ends_with("Request,")
        {
            found.push(name.to_string());
        }
    }
    found
}

/// The Markdown files under `dir`, in order, with those of its directories.
fn markdown_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    let mut files = Vec::new();
    for path in entries {
        if path.is_dir() {
            files.extend(markdown_files(&path)?);
        } else if path.extension().is_some_and(|extension| extension == "md") {
            files.push(path);
        }
    }
    Ok(files)
}

/// The Rust blocks of a Markdown text: the line each opens on, and its
/// lines without the indentation of the fence.
fn fragments(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut open: Option<(usize, usize, String)> = None;
    // Whether the line before was the one that names a program: its block
    // is that program, which cargo builds as an example.
    let mut program = false;
    let mut skipping = false;
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if skipping {
            skipping = !trimmed.starts_with("```");
            continue;
        }
        match &mut open {
            Some((_, _, _)) if trimmed.starts_with("```") => {
                let (start, _, body) = open.take().expect("a block is open");
                found.push((start, body));
            }
            Some((_, fence, body)) => {
                body.push_str(line.get((*fence).min(indent)..).unwrap_or(""));
                body.push('\n');
            }
            None if trimmed.trim_end() == "```rust" && program => skipping = true,
            None if trimmed.trim_end() == "```rust" => {
                open = Some((index + 1, indent, String::new()));
            }
            None => {}
        }
        program = program_named(line).is_some();
    }
    found
}

/// One fragment as a function that declares what the fragment assumes.
fn write_example(out: &mut String, file: &str, number: usize, body: &str) {
    let name: String = file
        .trim_end_matches(".md")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let _ = writeln!(out, "\n/// `{file}`, example {number}.");
    // The text is the documentation's, to the letter: rustfmt leaves it.
    let _ = writeln!(out, "#[rustfmt::skip]");
    let _ = writeln!(out, "mod {name}_{number} {{");
    let _ = writeln!(out, "    use super::given::*;\n");
    // `async` only for a fragment that awaits: a blocking fragment in an
    // `async fn` reads as a blocking call inside asynchronous code, which
    // it is not.
    let asynchronous = if body.contains(".await") {
        "async "
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "    {asynchronous}fn example() -> Result<(), Box<dyn std::error::Error>> {{"
    );
    for (word, declaration) in GIVEN {
        if mentions(body, word) {
            let _ = writeln!(out, "        {declaration}");
        }
    }
    for line in body.lines() {
        if line.trim().is_empty() {
            out.push('\n');
        } else {
            let _ = writeln!(out, "        {line}");
        }
    }
    out.push_str("        Ok(())\n    }\n}\n");
}

/// Whether `word` appears in `text` as a whole identifier.
fn mentions(text: &str, word: &str) -> bool {
    let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(is_part) && !after.is_some_and(is_part)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_rust_blocks_are_taken_and_ignored_ones_are_not() {
        let text = "a\n```rust\nlet a = 1;\n```\n```bash\nls\n```\n```rust,ignore\nx\n```\n  ```rust\n  b();\n  ```\n";
        let found = fragments(text);
        assert_eq!(
            found,
            [(2, "let a = 1;\n".to_string()), (11, "b();\n".to_string())]
        );
    }

    #[test]
    fn a_block_that_shows_a_program_is_written_from_its_file_and_is_no_fragment() {
        let text =
            "a\n<!-- example: x/y.rs -->\n```rust\nold();\n```\nb\n```rust\nlet a = 1;\n```\n";
        let read = |program: &str| {
            assert_eq!(program, "x/y.rs");
            Ok("fn main() {}\n".to_string())
        };
        let (current, programs) = with_programs(text, &read).unwrap();
        assert_eq!(programs, 1);
        assert_eq!(
            current,
            "a\n<!-- example: x/y.rs -->\n```rust\nfn main() {}\n```\nb\n```rust\nlet a = 1;\n```\n"
        );
        // Written once, it stays as it is.
        assert_eq!(with_programs(&current, &read).unwrap().0, current);
        assert_eq!(fragments(&current), [(7, "let a = 1;\n".to_string())]);

        let unfenced = "<!-- example: x/y.rs -->\ntext\n";
        assert!(with_programs(unfenced, &read).is_err());
    }

    #[test]
    fn the_calls_of_a_source_file_are_its_methods_that_borrow_the_client() {
        let source = "calls_on_one_object! {\n    /// *Destroy*.\n    destroy => DestroyRequest,\n}\n\
            for_both_clients! {\n    pub fn get(&mut self, id: Id) -> Call {}\n    pub fn encrypt(\n        &mut self,\n    ) -> Call {}\n}\n\
            impl Call {\n    pub fn iv(mut self) -> Self {}\n    pub fn $method(&mut self) {}\n}\n";
        assert_eq!(calls(source), ["get", "encrypt", "destroy"]);
    }

    #[test]
    fn a_name_is_given_only_when_the_whole_word_is_there() {
        assert!(mentions("client.get(&id)", "id"));
        assert!(!mentions("let identifier = hidden;", "id"));
        assert!(mentions("pool.get()", "pool"));
        assert!(!mentions("spool_it()", "pool"));
    }
}
