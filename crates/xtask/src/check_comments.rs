//! `cargo xtask check-comments [--check]`: the comment above each check of the
//! verification programs, in the eight languages: what it tries, the sections
//! of the standard that say so, and the message it sends.
//!
//! What it says is in `verifications/catalog/checks.txt`, and what of it is recorded is
//! compared with what the program in Rust sends by a test of that program
//! (`verifications/runners/rust/src/recorded.rs`). The comment of a check is where its
//! first line, `[id]`, is: whoever writes a check writes that line above its
//! call, and this writes the rest. Above a call that makes the checks of two
//! entries there are two.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::extract::SECTIONS;
use crate::{VERSIONS, csv};

#[allow(dead_code)] // `write` is for the recorder.
#[path = "../../../verifications/runners/rust/src/checks_file.rs"]
pub(crate) mod checks_file;

use checks_file::{Entry, names};

pub(crate) const LIST: &str = "verifications/catalog/checks.txt";

/// How long a line may be.
const WIDTH: usize = 100;

/// The names of this many checks are said, of a call that makes more.
const NAMED: usize = 4;

/// And of this many items that are not the same in them.
const CHANGES: usize = 5;

/// How a language writes a comment of several lines: what is before the first,
/// before the others, and the line that ends it.
struct Style {
    first: &'static str,
    next: &'static str,
    end: Option<&'static str>,
}

const SLASHES: Style = Style {
    first: "// ",
    next: "// ",
    end: None,
};
const HASH: Style = Style {
    first: "# ",
    next: "# ",
    end: None,
};
const STARS: Style = Style {
    first: "/* ",
    next: " * ",
    end: Some(" */"),
};

/// Each program: its folder, the ending of its files and how they comment.
const PROGRAMS: [(&str, &str, &Style); 8] = [
    ("rust", "rs", &SLASHES),
    ("c", "c", &STARS),
    ("java", "java", &SLASHES),
    ("csharp", "cs", &SLASHES),
    ("cpp", "cpp", &SLASHES),
    ("python", "py", &HASH),
    ("go", "go", &SLASHES),
    ("node", "ts", &SLASHES),
];

/// The titles of the sections of each version, with their numbers.
type Sections = Vec<(&'static str, Vec<Vec<String>>)>;

pub(crate) fn entries(root: &Path) -> Result<Vec<Entry>, String> {
    let text = fs::read_to_string(root.join(LIST)).map_err(|e| format!("{LIST}: {e}"))?;
    let (_, entries) = checks_file::parse(&text).map_err(|e| format!("{LIST}: {e}"))?;
    Ok(entries)
}

pub fn run(root: &Path, check: bool) -> Result<(), String> {
    let entries = entries(root)?;
    let mut sections: Sections = Vec::new();
    for version in VERSIONS {
        let file = format!("spec/{version}/sections.csv");
        let text = fs::read_to_string(root.join(&file)).map_err(|e| format!("{file}: {e}"))?;
        sections.push((
            version,
            csv::read(&text, &SECTIONS).map_err(|e| format!("{file}: {e}"))?,
        ));
    }
    let mut problems = Vec::new();
    let mut texts = Vec::new();
    for entry in &entries {
        if texts.iter().any(|(id, _)| *id == entry.id) {
            problems.push(format!("{LIST}: `{}` is there twice", entry.id));
        }
        match text(entry, &sections) {
            Ok(text) => texts.push((entry.id.clone(), text)),
            Err(error) => problems.push(format!("{LIST}: {}: {error}", entry.id)),
        }
    }
    let mut stale = Vec::new();
    for (folder, ending, style) in PROGRAMS {
        let mut found = BTreeSet::new();
        let mut changed = Vec::new();
        crate::common_tests::walk(
            &root.join("verifications/runners").join(folder),
            &mut |path, source| {
                if path
                    .extension()
                    .is_some_and(|extension| extension == ending)
                {
                    let (wanted, ids) = commented(source, style, &texts);
                    found.extend(ids);
                    if wanted != source {
                        changed.push((path.to_owned(), wanted));
                    }
                }
            },
        )?;
        for entry in &entries {
            if !found.contains(&entry.id) && (folder == "rust" || is_of_all(entry)) {
                problems.push(format!(
                    "verifications/runners/{folder}: no check with the line `[{}]` above it",
                    entry.id
                ));
            }
        }
        for id in found {
            if !texts.iter().any(|(known, _)| *known == id) {
                problems.push(format!(
                    "verifications/runners/{folder}: `[{id}]` is not in {LIST}"
                ));
            }
        }
        for (path, wanted) in changed {
            let name = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .display()
                .to_string();
            if check {
                stale.push(name);
            } else {
                fs::write(&path, wanted).map_err(|e| format!("{name}: {e}"))?;
                println!("wrote {name}");
            }
        }
    }
    if !stale.is_empty() {
        problems.push(format!(
            "the comments of these are not those of {LIST}: {}. Run `cargo xtask check-comments`.",
            stale.join(", ")
        ));
    }
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    println!(
        "check-comments: {} comments in each language",
        entries.len()
    );
    Ok(())
}

/// Whether the eight programs have it, and not only that of Rust.
fn is_of_all(entry: &Entry) -> bool {
    // Those of an option have no row: the option of a suite of the eight.
    let table = entry.id.split('/').next().unwrap_or_default();
    !only_rust(table)
}

/// Whether only the program in Rust makes the checks of a table.
pub(crate) fn only_rust(table: &str) -> bool {
    ["oasis", "security", "load", "tools", "vendor-cases"]
        .iter()
        .any(|suite| table.starts_with(suite))
}

/// The id of a line that starts a comment.
fn id_of(line: &str) -> Option<&str> {
    let line = line.trim();
    let starts = [SLASHES.first, HASH.first, STARS.first];
    let rest = starts.iter().find_map(|start| line.strip_prefix(start))?;
    let id = rest
        .trim_end_matches(" */")
        .strip_prefix('[')?
        .strip_suffix(']')?;
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "/-".contains(c);
    (id.contains('/') && id.chars().all(plain)).then_some(id)
}

/// `source` with its comments written, and the ids it has.
fn commented(
    source: &str,
    style: &Style,
    texts: &[(String, Vec<String>)],
) -> (String, Vec<String>) {
    let mut out = String::new();
    let mut ids = Vec::new();
    let mut lines = source.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        let Some(id) = id_of(line) else {
            out += line;
            continue;
        };
        ids.push(id.to_owned());
        let Some((_, text)) = texts.iter().find(|(known, _)| known == id) else {
            out += line;
            continue;
        };
        // What was written the last time.
        let mut inside = !line.contains("*/");
        while inside
            && let Some(next) = lines.peek()
            && next.trim_start().starts_with(style.next.trim())
            && id_of(next).is_none()
        {
            inside = style.end.is_none() || !next.contains("*/");
            lines.next();
        }
        let indent = &line[..line.len() - line.trim_start().len()];
        let ending = if line.ends_with("\r\n") { "\r\n" } else { "\n" };
        let width = WIDTH
            - indent
                .chars()
                .map(|c| if c == '\t' { 4 } else { 1 })
                .sum::<usize>();
        let wrapped = wrapped(text, width - style.next.len());
        let last = wrapped.len() - 1;
        for (number, line) in wrapped.iter().enumerate() {
            let start = if number == 0 { style.first } else { style.next };
            let end = style.end.filter(|_| number == last).unwrap_or_default();
            out += &format!(
                "{indent}{}{end}{ending}",
                format!("{start}{line}").trim_end()
            );
        }
    }
    (out, ids)
}

/// The lines of a comment in `width`. One of a message, which has a space
/// before, is cut only before its value.
fn wrapped(text: &[String], width: usize) -> Vec<String> {
    let mut out = Vec::new();
    for line in text {
        if line.starts_with(' ') {
            let indent = line.len() - line.trim_start().len();
            match line.split_once(" value=") {
                Some((before, value)) if line.chars().count() > width => {
                    out.push(before.to_owned());
                    out.push(format!("{}value={value}", " ".repeat(indent + 4)));
                }
                _ => out.push(line.clone()),
            }
            continue;
        }
        let mut current = String::new();
        for word in line.split(' ') {
            if !current.is_empty() && current.chars().count() + 1 + word.chars().count() > width {
                out.push(std::mem::take(&mut current));
            }
            if !current.is_empty() {
                current.push(' ');
            }
            current += word;
        }
        out.push(current);
    }
    out
}

/// What the comment of an entry says, not wrapped.
fn text(entry: &Entry, sections: &Sections) -> Result<Vec<String>, String> {
    if entry.tests.is_empty() || entry.tests == "TODO" {
        return Err("it does not say what it `tests`".into());
    }
    let mut out = vec![format!("[{}]", entry.id), entry.tests.clone()];
    let names = names(&entry.rows);
    if names.len() > 1 {
        let first = names[..names.len().min(NAMED)].join(" | ");
        let more = if names.len() > NAMED {
            " | and more"
        } else {
            ""
        };
        out.push(format!("It makes {} checks: {first}{more}.", names.len()));
    }
    if !entry.standard.is_empty() {
        let cited: Result<Vec<String>, String> = entry
            .standard
            .iter()
            .map(|title| cited(title, sections))
            .collect();
        out.push(format!("KMIP: {}.", cited?.join("; ")));
    }
    match &entry.none {
        Some(why) => out.push(format!("No message here: {why}")),
        None if entry.requests.len() != entry.shows.len() => {
            return Err(
                "what it `shows` is not recorded (verifications/runners/rust/src/recorded.rs)"
                    .into(),
            );
        }
        None => {}
    }
    for request in &entry.requests {
        let mut said = format!("It sends, in KMIP {}", request.version);
        if !request.of.is_empty() {
            said += &format!(", for {}", request.of);
        }
        if !request.changes.is_empty() {
            let more = if request.changes.len() > CHANGES {
                " and more"
            } else {
                ""
            };
            let changes = &request.changes[..request.changes.len().min(CHANGES)];
            said += &format!(" (in the others change {}{more})", changes.join(", "));
        }
        out.push(said + ":");
        out.extend(request.lines.iter().map(|line| format!("  {line}")));
    }
    Ok(out)
}

/// A section by its title, with its number in each version that has it. Of two
/// with one title it is the first: the operation a client sends, and not the
/// one of the server.
fn cited(title: &str, sections: &Sections) -> Result<String, String> {
    // Each number with the versions that have it there.
    let mut numbers: Vec<(&str, Vec<&str>)> = Vec::new();
    for (version, sections) in sections {
        let Some(section) = sections.iter().find(|section| section[1] == title) else {
            continue;
        };
        match numbers.last_mut() {
            Some((number, versions)) if *number == section[0] => versions.push(version),
            _ => numbers.push((&section[0], vec![version])),
        }
    }
    match numbers.as_slice() {
        [] => Err(format!("no version of KMIP has a section `{title}`")),
        [(number, versions)] if versions.len() == VERSIONS.len() => {
            Ok(format!("{title} ({number})"))
        }
        numbers => {
            let numbers = numbers.iter();
            let numbers = numbers.map(|(n, versions)| format!("{n} in {}", versions.join(" and ")));
            let numbers: Vec<String> = numbers.collect();
            Ok(format!("{title} ({})", numbers.join(", ")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use checks_file::{Request, Row, Shown};

    fn entry() -> Entry {
        Entry {
            id: "operations/activate".into(),
            tests: "The key is Active after it.".into(),
            standard: vec!["Activate".into()],
            shows: vec![Shown {
                operation: "Activate".into(),
                which: 1,
                whole: false,
            }],
            none: None,
            rows: vec![Row {
                table: "operations".into(),
                row: "Activate".into(),
                check: "a key".into(),
                sent: "Create; Activate".into(),
            }],
            requests: vec![Request {
                version: "2.1".into(),
                of: String::new(),
                changes: Vec::new(),
                lines: vec!["<Operation type=\"Enumeration\" value=\"Activate\"/>".into()],
            }],
        }
    }

    fn sections() -> Sections {
        let section = |number: &str| vec![vec![number.to_owned(), "Activate".to_owned()]];
        vec![
            ("2.0", section("6.1.1")),
            ("2.1", section("6.1.1")),
            ("3.0", section("6.1.2")),
        ]
    }

    #[test]
    fn a_comment_is_written_in_each_style_and_stays() {
        let texts = vec![(entry().id, text(&entry(), &sections()).unwrap())];
        let said = "[operations/activate]\nThe key is Active after it.\n\
                    KMIP: Activate (6.1.1 in 2.0 and 2.1, 6.1.2 in 3.0).\n\
                    It sends, in KMIP 2.1:\n  <Operation type=\"Enumeration\" value=\"Activate\"/>";
        for (style, source, call) in [
            (
                &SLASHES,
                "\tf();\n\t// [operations/activate]\n",
                "\ts.check(1)\n// other\n",
            ),
            (
                &HASH,
                "# mine\n# [operations/activate]\n# old\n",
                "s.check(1)\n",
            ),
            (
                &STARS,
                "    /* [operations/activate] */\n",
                "    check(s);\n    /* other */\n",
            ),
            (
                &STARS,
                "  /* [operations/activate]\n   * old\n   */\n",
                "  check(s);\n",
            ),
        ] {
            let (made, ids) = commented(&format!("{source}{call}"), style, &texts);
            assert_eq!(ids, ["operations/activate"]);
            assert!(made.ends_with(call), "{made}");
            let comment = made.strip_suffix(call).unwrap();
            let comment: Vec<&str> = comment
                .lines()
                .filter(|l| !l.contains("f();") && !l.contains("mine"))
                .collect();
            let bare: Vec<String> = comment
                .iter()
                .map(|line| {
                    let line = line.trim_start().trim_end_matches(" */");
                    let start = [style.first, style.next.trim_start()];
                    let start = start
                        .iter()
                        .find(|start| line.starts_with(**start))
                        .unwrap();
                    line[start.len()..].to_owned()
                })
                .collect();
            assert_eq!(bare.join("\n"), said);
            assert_eq!(commented(&made, style, &texts).0, made, "written again");
        }
    }

    #[test]
    fn a_title_that_no_version_has_is_an_error() {
        let wrong = Entry {
            standard: vec!["Activation".into()],
            ..entry()
        };
        assert!(text(&wrong, &sections()).is_err());
        let unrecorded = Entry {
            requests: Vec::new(),
            ..entry()
        };
        assert!(text(&unrecorded, &sections()).is_err());
    }

    #[test]
    fn a_link_is_not_an_id() {
        for line in [
            "// [`x`](y)",
            "/// [a/b]",
            "// [Decision 1]",
            "// [a]",
            "x // [a/b]",
        ] {
            assert_eq!(id_of(line), None, "{line}");
        }
        assert_eq!(id_of("  /* [a/b-1] */"), Some("a/b-1"));
    }
}
