//! Checks that the texts of the library and of the bindings are ASCII.
//!
//! A message, a hint, a detail or a line of the logs is printed on consoles
//! of every kind, and one in an old code page (Windows) shows a character it
//! lacks as `?`. So the library's own words have none but ASCII; what the
//! server, the system or the program said is written as it came
//! (`docs/decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md`).
//!
//! The rule looks at the string and character literals of the source, which
//! is where every such text is written: a character that is not ASCII, or
//! the escape of one (`\u{2014}`, `\u2014`). Comments, docstrings and tests
//! are not looked at. The hints of `crates/kmipkit-ffi/tests/hints.txt` and
//! the names the Java binding gives them are read whole.
//!
//! What a literal cannot show, a text made when the program runs, is held
//! by tests: `kmipkit/tests/logs.rs` reads every line of a key's life, and
//! `logging::Time` writes a duration, which Rust writes with a Greek letter.

use std::fs;
use std::path::{Path, PathBuf};

/// The directories where the texts are written: those of the library and
/// the bindings, and the logger of the programs, which the C library shares.
const SOURCES: [&str; 23] = [
    "crates/kmipkit/src",
    "crates/kmipkit-agility/src",
    "crates/kmipkit-agility-ffi/src",
    "crates/kmipkit-kubernetes/src",
    "crates/kmipkit-pkcs11/src",
    "crates/kmipkit-ffi/src",
    "crates/kmipkit-probe/src/logs",
    "bindings/go",
    "bindings/java/src/main/java",
    "bindings/csharp/src/KmipKit",
    "bindings/cpp/include",
    "bindings/cpp/src",
    "bindings/java-agility/src/main/java",
    "bindings/csharp-agility/src/KmipKit.Agility",
    "bindings/java-spring-boot/src/main/java",
    "bindings/csharp-aspnetcore/src/KmipKit.AspNetCore",
    "ides/jetbrains/src/main/java",
    "bindings/cpp-agility/include",
    "bindings/cpp-agility/src",
    "bindings/python-agility/src/kmipkit_agility",
    "bindings/go-agility",
    "bindings/go-terraform",
    "bindings/python/src",
];

/// Texts that are data: read whole.
const DATA: [&str; 3] = [
    "crates/kmipkit-ffi/tests/hints.txt",
    "bindings/java/src/main/resources/io/github/kmipkit/c-names.txt",
    "bindings/csharp/src/KmipKit/Generated/c-names.txt",
];

/// Files whose literals are not looked at, and why.
const EXEMPT: [(&str, &str); 2] = [
    (
        "crates/kmipkit/src/profiles/generated.rs",
        "the notes of the profiles cite the specification by section: data a program asks for, in \
         no message and no line of the logs",
    ),
    (
        "crates/kmipkit-ffi/src/samples.rs",
        "values for the tests alone, some with a letter that is not ASCII on purpose",
    ),
];

/// Characters the code looks for or puts in the words of others, not in
/// its own: the file, the literal and why. One that is no longer there has
/// to leave the list.
const ALLOWED: [(&str, &str, &str); 17] = [
    (
        "crates/kmipkit/src/codec/describe.rs",
        r"\u{2028}",
        "looked for",
    ),
    (
        "crates/kmipkit/src/codec/describe.rs",
        r"\u{2029}",
        "looked for",
    ),
    (
        "crates/kmipkit/src/profiles/format.rs",
        r"\u{2028}",
        "looked for",
    ),
    (
        "crates/kmipkit/src/profiles/format.rs",
        r"\u{2029}",
        "looked for",
    ),
    (
        "crates/kmipkit-probe/src/logs/environment.rs",
        r"\u{2028}",
        "looked for",
    ),
    (
        "crates/kmipkit-probe/src/logs/environment.rs",
        r"\u{2029}",
        "looked for",
    ),
    ("crates/kmipkit/src/codec/xml.rs", r"\u{FFFE}", "looked for"),
    ("crates/kmipkit/src/codec/xml.rs", r"\u{FFFF}", "looked for"),
    ("crates/kmipkit/src/logging.rs", r"\u{b5}", "replaced"),
    ("crates/kmipkit/src/transfer.rs", r"\u{ff1d}", "looked for"),
    ("crates/kmipkit/src/transfer.rs", r"\u{ff0b}", "looked for"),
    ("crates/kmipkit/src/transfer.rs", r"\u{ff0d}", "looked for"),
    ("crates/kmipkit/src/transfer.rs", r"\u{ff20}", "looked for"),
    (
        "bindings/go/memory.go",
        r"\uFFFD",
        "in a text of the program that is not UTF-8",
    ),
    (
        "bindings/java/src/main/java/io/github/kmipkit/Marshal.java",
        r"\uFFFD",
        "in a text of the program that is not Unicode",
    ),
    (
        "crates/kmipkit-agility/src/names.rs",
        r"\u{2028}",
        "looked for",
    ),
    (
        "crates/kmipkit-agility/src/names.rs",
        r"\u{2029}",
        "looked for",
    ),
];

/// What breaks the rule, each as `path:line: ...`.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    let mut unused: Vec<_> = ALLOWED.iter().collect();
    let mut problem = |name: &str, line: usize, text: &str| {
        problems.push(format!(
            "{name}:{line}: a text of the library is ASCII, and this one is not: {text}"
        ));
    };
    for source in SOURCES {
        let mut files = Vec::new();
        list(&root.join(source), &mut files)?;
        if files.is_empty() {
            return Err(format!("{source} has no source file"));
        }
        for (path, language) in files {
            let name = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if EXEMPT.iter().any(|(exempt, _)| *exempt == name) {
                continue;
            }
            for (line, literal) in scan(&read(&path)?, language) {
                let allowed =
                    |(path, text, _): &(&str, &str, &str)| *path == name && *text == literal;
                if ALLOWED.iter().any(allowed) {
                    unused.retain(|entry| !allowed(entry));
                } else {
                    problem(&name, line, &literal);
                }
            }
        }
    }
    for data in DATA {
        for (index, line) in read(&root.join(data))?.lines().enumerate() {
            if !line.is_ascii() {
                problem(data, index + 1, line);
            }
        }
    }
    for (path, text, why) in unused {
        problems.push(format!(
            "crates/xtask/src/ascii.rs: {path} no longer has the character {text} ({why}): take it \
             off the list"
        ));
    }
    Ok(problems)
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The source files under `directory`, but tests, examples and hidden
/// directories.
fn list(directory: &Path, out: &mut Vec<(PathBuf, Language)>) -> Result<(), String> {
    let failed = |e| format!("{}: {e}", directory.display());
    let mut entries = fs::read_dir(directory)
        .map_err(failed)?
        .map(|entry| entry.map(|entry| entry.path()).map_err(failed))
        .collect::<Result<Vec<PathBuf>, String>>()?;
    entries.sort();
    for path in entries {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        if path.is_dir() {
            if !name.starts_with('.')
                && name != "examples"
                && name != "build"
                && name != "bin"
                && name != "obj"
            {
                list(&path, out)?;
            }
        } else if let Some(language) = Language::of(&path)
            && name != "tests.rs"
            && !name.ends_with("_test.go")
        {
            out.push((path.clone(), language));
        }
    }
    Ok(())
}

/// How a language writes its comments and its texts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Language {
    Rust,
    /// C++ headers and sources.
    Cpp,
    /// Go, and the C of its shim, which has no raw texts.
    Go,
    Java,
    CSharp,
    Python,
}

impl Language {
    fn of(path: &Path) -> Option<Language> {
        match path.extension()?.to_str()? {
            "rs" => Some(Language::Rust),
            "cpp" | "hpp" | "inc" => Some(Language::Cpp),
            "go" | "c" | "h" => Some(Language::Go),
            "java" => Some(Language::Java),
            "cs" => Some(Language::CSharp),
            "py" => Some(Language::Python),
            _ => None,
        }
    }
}

/// The literals of `text` that are not ASCII: the line each starts at and
/// its first line.
fn scan(text: &str, language: Language) -> Vec<(usize, String)> {
    // The unit tests of a Rust file are at its end.
    let text = match text.find("\n#[cfg(test)]\nmod ") {
        Some(end) if language == Language::Rust => &text[..end],
        _ => text,
    };
    let mut found = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        if let Some(length) = comment(rest, language) {
            at += length;
        } else if let Some(opening) = opening(rest, language) {
            let body = at + opening.length;
            let end = body + closing(&text[body..], &opening);
            let literal = &text[body..end];
            // A docstring is a text in triple quotes that starts its line.
            let line_before = text[..at].rsplit('\n').next().unwrap_or_default();
            let docstring = language == Language::Python
                && opening.end.len() == 3
                && line_before.trim().is_empty();
            let ascii = literal.is_ascii() && (opening.raw || !escapes_more(literal));
            if !docstring && !ascii {
                let line = text[..at].matches('\n').count() + 1;
                let shown = literal.trim_start().lines().next().unwrap_or_default();
                found.push((line, shown.to_string()));
            }
            at = end + opening.end.len();
        } else {
            at += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    found
}

/// The length of the comment `rest` starts with, if it does.
fn comment(rest: &str, language: Language) -> Option<usize> {
    let (line, block) = match language {
        Language::Python => ("#", None),
        _ => ("//", Some("/*")),
    };
    if rest.starts_with(line) {
        return Some(rest.find('\n').unwrap_or(rest.len()));
    }
    if block.is_some_and(|block| rest.starts_with(block)) {
        return Some(rest.find("*/").map_or(rest.len(), |end| end + 2));
    }
    None
}

/// The start of a text.
struct Opening {
    /// How long it is: the quotes, and what Rust writes before them.
    length: usize,
    /// What ends the text.
    end: String,
    /// Whether a backslash is only that.
    raw: bool,
}

/// The start of the text `rest` starts with, if it starts with one.
fn opening(rest: &str, language: Language) -> Option<Opening> {
    let quotes: &[&str] = match language {
        Language::Python => &["\"\"\"", "'''", "\"", "'"],
        Language::Java | Language::CSharp => &["\"\"\"", "\"", "'"],
        Language::Cpp => {
            if let Some(after) = rest.strip_prefix("R\"")
                && let Some(paren) = after.find('(')
                && paren <= 16
                && !after[..paren]
                    .chars()
                    .any(|c| c.is_whitespace() || c == ')')
            {
                let delim = &after[..paren];
                return Some(Opening {
                    length: 2 + paren + 1,
                    end: format!("){delim}\""),
                    raw: true,
                });
            }
            let mut after = rest.chars().skip(1);
            match (after.next(), after.next()) {
                (Some('\\'), _) | (_, Some('\'')) => &["\"", "'"],
                _ => &["\""],
            }
        }
        Language::Go => &["`", "\"", "'"],
        Language::Rust => {
            if let Some(after) = rest.strip_prefix('r') {
                let hashes = after.len() - after.trim_start_matches('#').len();
                if after[hashes..].starts_with('"') {
                    return Some(Opening {
                        length: hashes + 2,
                        end: format!("\"{}", "#".repeat(hashes)),
                        raw: true,
                    });
                }
            }
            // `'a'` and `'\n'` are characters; `'a` is a lifetime.
            let mut after = rest.chars().skip(1);
            match (after.next(), after.next()) {
                (Some('\\'), _) | (_, Some('\'')) => &["\"", "'"],
                _ => &["\""],
            }
        }
    };
    let quote = quotes.iter().find(|quote| rest.starts_with(**quote))?;
    Some(Opening {
        length: quote.len(),
        end: (*quote).to_string(),
        raw: *quote == "`",
    })
}

/// Where the text that starts with `body` ends.
fn closing(body: &str, opening: &Opening) -> usize {
    let mut escaped = false;
    for (at, character) in body.char_indices() {
        if escaped {
            escaped = false;
        } else if body[at..].starts_with(&opening.end) {
            return at;
        } else {
            escaped = character == '\\' && !opening.raw;
        }
    }
    body.len()
}

/// Whether `literal` has the escape of a character that is not ASCII:
/// `\u{2014}` in Rust, `\u2014` and `\U00002014` in the others.
fn escapes_more(literal: &str) -> bool {
    let mut characters = literal.chars();
    while let Some(character) = characters.next() {
        if character != '\\' {
            continue;
        }
        let most = match characters.next() {
            Some('u') if characters.as_str().starts_with('{') => {
                characters.next();
                6
            }
            Some('u') => 4,
            Some('U') => 8,
            _ => continue,
        };
        let digits: String = characters
            .as_str()
            .chars()
            .take(most)
            .take_while(char::is_ascii_hexdigit)
            .collect();
        if u32::from_str_radix(&digits, 16).is_ok_and(|code| code > 0x7f) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str, language: Language) -> Vec<usize> {
        scan(text, language)
            .into_iter()
            .map(|(line, _)| line)
            .collect()
    }

    #[test]
    fn finds_the_texts_that_are_not_ascii() {
        let rust = "// a \u{2014} b\n/* \u{a7} \" */\nlet a = \"x \u{2014} \\\" y\";\n\
                    fn f<'a>(x: &'a str) { '\u{2014}'; r#\"\" \u{e9}\"#; \"\\u{2014}\"; \"\\u{b}\" }\n\
                    let b = \"plain \\\\\";\n\n#[cfg(test)]\nmod tests { \"\u{e9}\" }\n";
        assert_eq!(lines(rust, Language::Rust), [3, 4, 4, 4]);
        let go = "// \u{e9}\nvar a = `\u{e9} \\`\nvar b = \"ok\" /* \u{e9} */ + \"\\u00e9\"\n";
        assert_eq!(lines(go, Language::Go), [2, 3]);
        let java =
            "/** \u{2014} */\nString a = \"\"\"\n  \u{e9} \"x\"\n  \"\"\";\nchar c = '\\u00e9';\n";
        assert_eq!(lines(java, Language::Java), [2, 5]);
        let python =
            "def f():\n    \"\"\"A \u{a7}.\"\"\"\n    # \u{e9}\n    return 'a' + f\"\u{e9}\"\n";
        assert_eq!(lines(python, Language::Python), [4]);
        let cpp = "// \u{2014}\n/* \u{a7} */\nauto a = R\"x(\u{e9})x\";\nauto b = \"\\u00e9\";\nint n = 1'000;\n";
        assert_eq!(lines(cpp, Language::Cpp), [3, 4]);
    }

    #[test]
    fn the_exempt_files_exist() {
        for (path, reason) in EXEMPT {
            assert!(crate::repo_root().join(path).is_file(), "{path}: {reason}");
        }
    }
}
