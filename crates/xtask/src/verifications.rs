//! Whether the catalogues of the verification battery agree: the tables of
//! the report and their rows, written by hand once per language under
//! `verifications/`. A row is what a claims file names and what two reports
//! are compared by, so they must hold the same tables, with the same
//! keys, titles and headings, and the same rows in the same order. C++ has
//! none of its own: it compiles the one of C.
//!
//! The catalogues are read as tokens (string literals and names), not
//! parsed: Rust writes the rows inside each table; C, Go, Java, C#, Python and
//! Node.js write each list of rows once, under a name that ends in `_ROWS` or
//! `Rows`, and the table by its key, title, heading and that name. A file
//! that does not have one of these shapes is an error, not a guess.
//!
//! Each table is of a suite and a part of it, and the suite `post-quantum` is
//! a list of rows of other tables (`VIEWS`), which must be the same too. Every
//! row of the suites that try the library (all but `kmip`) must be named in
//! the checks of each language: one that no check names would be a row that
//! says nothing.

use std::fs;
use std::path::Path;

/// Each language: its folder, and the catalogue it compiles. The others are
/// compared with the first.
const LANGUAGES: [(&str, &str); 8] = [
    ("verifications/rust", "src/catalogue.rs"),
    ("verifications/c", "catalogue.c"),
    ("verifications/cpp", "../c/catalogue.c"),
    ("verifications/go", "catalogue.go"),
    (
        "verifications/java",
        "src/main/java/io/github/kmipkit/verify/Catalogue.java",
    ),
    ("verifications/csharp", "KmipKit.Verify/Catalogue.cs"),
    ("verifications/python", "src/kmipkit_verify/catalogue.py"),
    ("verifications/node", "src/catalogue.ts"),
];

/// The suites that only the program of Rust has (docs/decisions/0082).
const ONLY_RUST: [&str; 4] = ["oasis", "security", "load", "tools"];

/// What the source of a program has once it has the suites.
// shortcut: a language without it is told, and not a problem; to be an error
// when the eight have them (1.5.0).
const HAS_SUITES: &str = "list-suites";

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Text(String),
    Name(String),
}

#[derive(Debug, PartialEq)]
pub(crate) struct Table {
    /// The suite and its part.
    suite: String,
    part: String,
    pub(crate) key: String,
    title: String,
    heading: String,
    pub(crate) rows: Vec<String>,
}

/// The tables of the catalogue of Rust.
pub(crate) fn reference(root: &Path) -> Result<Vec<Table>, String> {
    let (folder, file) = LANGUAGES[0];
    read(&root.join(folder).join(file)).map(|(tables, _)| tables)
}

/// The tables of a catalogue, and its `VIEWS`.
fn read(path: &Path) -> Result<(Vec<Table>, Vec<String>), String> {
    let wrong = |e: String| format!("{}: {e}", path.display());
    let source = fs::read_to_string(path).map_err(|e| wrong(e.to_string()))?;
    let python = path.extension().is_some_and(|extension| extension == "py");
    let tokens = tokens(&source, python).map_err(wrong)?;
    // `part|table|row`, as nothing else in a catalogue is written.
    let views = tokens.iter().filter_map(|token| match token {
        Token::Text(text) if text.matches('|').count() == 2 => Some(text.clone()),
        _ => None,
    });
    let views = views.collect();
    Ok((tables(&tokens).map_err(wrong)?, views))
}

/// The languages whose program does not have the suites yet.
pub(crate) fn without_suites(root: &Path) -> Result<Vec<&'static str>, String> {
    let mut without = Vec::new();
    for (folder, _) in LANGUAGES {
        if !sources(&root.join(folder), "")?
            .iter()
            .any(|source| source.contains(HAS_SUITES))
        {
            without.push(folder.trim_start_matches("verifications/"));
        }
    }
    Ok(without)
}

/// The sources of a program, but its catalogue.
fn sources(folder: &Path, catalogue: &str) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    crate::common_tests::walk(folder, &mut |path, source| {
        let code = ["rs", "c", "h", "cpp", "hpp", "go", "java", "cs", "py", "ts"];
        let extension = path.extension().and_then(|e| e.to_str());
        if extension.is_some_and(|e| code.contains(&e)) && path != folder.join(catalogue) {
            found.push(source.to_owned());
        }
    })?;
    Ok(found)
}

/// What differs between the catalogues, one line each; empty if they agree.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let waiting = without_suites(root)?;
    if !waiting.is_empty() {
        println!(
            "verifications: without the suites yet, and not compared: {}",
            waiting.join(", ")
        );
    }
    let mut found = Vec::new();
    let mut first: Option<(Vec<Table>, Vec<String>)> = None;
    for (folder, catalogue) in LANGUAGES {
        if waiting.contains(&folder.trim_start_matches("verifications/")) {
            continue;
        }
        let (tables, views) = read(&root.join(folder).join(catalogue))?;
        let sources = sources(&root.join(folder), catalogue)?;
        // The cases of OASIS are found by the start of their names, and the
        // program itself proves that each is of one row.
        let named = |table: &&Table| !["kmip", "oasis"].contains(&table.suite.as_str());
        for table in tables.iter().filter(named) {
            for row in &table.rows {
                let quoted = [format!("\"{row}\""), format!("'{row}'")];
                if !sources
                    .iter()
                    .any(|source| quoted.iter().any(|quoted| source.contains(quoted)))
                {
                    found.push(format!(
                        "{folder}: no check names the row `{row}` of `{}`",
                        table.key
                    ));
                }
            }
        }
        let Some((reference, theirs)) = &first else {
            let shared = tables
                .into_iter()
                .filter(|table| !ONLY_RUST.contains(&table.suite.as_str()));
            first = Some((shared.collect(), views));
            continue;
        };
        let mut problems = compare(reference, &tables);
        if *theirs != views {
            problems.push("the rows of post-quantum (VIEWS) are not the same".into());
        }
        found.extend(problems.into_iter().map(|problem| {
            format!("{folder}/{catalogue}: {problem} (compared with verifications/rust)")
        }));
    }
    Ok(found)
}

/// The pages that explain a run, besides the README of each program.
const PAGES: [&str; 4] = [
    "verifications/README.md",
    "docs/interop.md",
    "docs/adding-a-server.md",
    "docs/verifying-your-server.md",
];

/// The pages that explain a run without the warning of what the constraints
/// and the defaults of a server do to it, and it to them: always there.
pub fn without_warning(root: &Path) -> Result<Vec<String>, String> {
    let readmes = LANGUAGES.map(|(folder, _)| format!("{folder}/README.md"));
    let mut found = Vec::new();
    for page in PAGES.map(String::from).iter().chain(&readmes) {
        let text = fs::read_to_string(root.join(page)).map_err(|e| format!("{page}: {e}"))?;
        if !warns(&text) {
            found.push(format!(
                "{page}: no `> [!WARNING]` block that speaks of constraints and defaults"
            ));
        }
    }
    Ok(found)
}

fn warns(text: &str) -> bool {
    text.split("> [!WARNING]\n").skip(1).any(|rest| {
        let block: Vec<&str> = rest.lines().take_while(|l| l.starts_with('>')).collect();
        let block = block.join("\n").to_lowercase();
        block.contains("constraints") && block.contains("defaults")
    })
}

/// What `other` has that `reference` does not, and the other way round.
fn compare(reference: &[Table], other: &[Table]) -> Vec<String> {
    let mut found = Vec::new();
    let keys = |tables: &[Table]| tables.iter().map(|t| t.key.clone()).collect::<Vec<_>>();
    for table in reference {
        let Some(theirs) = other.iter().find(|t| t.key == table.key) else {
            found.push(format!("no table `{}`", table.key));
            continue;
        };
        if (&theirs.title, &theirs.heading) != (&table.title, &table.heading) {
            found.push(format!(
                "table `{}` is titled `{}` / `{}`, not `{}` / `{}`",
                table.key, theirs.title, theirs.heading, table.title, table.heading
            ));
        }
        if (&theirs.suite, &theirs.part) != (&table.suite, &table.part) {
            found.push(format!(
                "table `{}` is of {}:{}, not of {}:{}",
                table.key, theirs.suite, theirs.part, table.suite, table.part
            ));
        }
        for row in &table.rows {
            if !theirs.rows.contains(row) {
                found.push(format!("table `{}` has no row `{row}`", table.key));
            }
        }
        for row in &theirs.rows {
            if !table.rows.contains(row) {
                found.push(format!("table `{}` has a row `{row}` too many", table.key));
            }
        }
        let mut seen = Vec::new();
        for row in &theirs.rows {
            if seen.contains(&row) {
                found.push(format!("table `{}` has the row `{row}` twice", table.key));
            }
            seen.push(row);
        }
        let shared = |a: &Table, b: &Table| {
            a.rows
                .iter()
                .filter(|row| b.rows.contains(row))
                .cloned()
                .collect::<Vec<_>>()
        };
        if shared(table, theirs) != shared(theirs, table) {
            found.push(format!(
                "table `{}` has its rows in another order",
                table.key
            ));
        }
    }
    for table in other {
        if !reference.iter().any(|t| t.key == table.key) {
            found.push(format!("a table `{}` too many", table.key));
        }
    }
    let (ours, theirs) = (keys(reference), keys(other));
    let common = |a: &[String], b: &[String]| {
        a.iter()
            .filter(|key| b.contains(key))
            .cloned()
            .collect::<Vec<_>>()
    };
    if common(&ours, &theirs) != common(&theirs, &ours) {
        found.push("the tables are in another order".into());
    }
    found
}

/// The string literals and names of `source`, without comments and
/// punctuation. `hash` says that `#` starts a comment (Python), and not
/// `//` or `/*`.
fn tokens(source: &str, hash: bool) -> Result<Vec<Token>, String> {
    let chars: Vec<char> = source.chars().collect();
    let mut found = Vec::new();
    let mut i = 0;
    let starts = |i: usize, text: &str| {
        text.chars()
            .enumerate()
            .all(|(n, c)| chars.get(i + n) == Some(&c))
    };
    while i < chars.len() {
        let c = chars[i];
        if (hash && c == '#') || (!hash && starts(i, "//")) {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if !hash && starts(i, "/*") {
            i += 2;
            while i < chars.len() && !starts(i, "*/") {
                i += 1;
            }
            i += 2;
        } else if hash && starts(i, "\"\"\"") {
            // A docstring.
            i += 3;
            while i < chars.len() && !starts(i, "\"\"\"") {
                i += 1;
            }
            i += 3;
        } else if c == '"' {
            let mut text = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None | Some('\n') => return Err("a string that does not end".into()),
                    Some('"') => break,
                    Some('\\') => {
                        text.push(*chars.get(i + 1).ok_or("a string that does not end")?);
                        i += 2;
                    }
                    Some(&other) => {
                        text.push(other);
                        i += 1;
                    }
                }
            }
            i += 1;
            found.push(Token::Text(text));
        } else if c.is_alphanumeric() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            found.push(Token::Name(chars[start..i].iter().collect()));
        } else {
            i += 1;
        }
    }
    Ok(found)
}

/// Whether `name` is that of a list of rows.
fn is_rows(name: &str) -> bool {
    name.ends_with("_ROWS") || name.ends_with("Rows")
}

/// The texts from `tokens[start]` on, up to the first name.
fn texts(tokens: &[Token], start: usize) -> Vec<String> {
    tokens[start..]
        .iter()
        .map_while(|token| match token {
            Token::Text(text) => Some(text.clone()),
            Token::Name(_) => None,
        })
        .collect()
}

/// The tables of a catalogue, in their order.
fn tables(tokens: &[Token]) -> Result<Vec<Table>, String> {
    let text = |i: usize| match tokens.get(i) {
        Some(Token::Text(text)) => Some(text.clone()),
        _ => None,
    };
    let name = |i: usize, expected: &str| tokens.get(i) == Some(&Token::Name(expected.into()));
    // Each list of rows, by name, from its first mention: its definition.
    let mut lists: Vec<(String, Vec<String>)> = Vec::new();
    let mut used: Vec<String> = Vec::new();
    let mut found = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        let Token::Name(list) = token else { continue };
        if is_rows(list) && !lists.iter().any(|(defined, _)| defined == list) {
            // What stands between the name and the first row: `= []string`,
            // `= List.of`, `[] =`...
            let first = (i + 1..tokens.len().min(i + 6))
                .find(|&j| matches!(tokens[j], Token::Text(_)))
                .ok_or_else(|| format!("`{list}` is not followed by its rows"))?;
            lists.push((list.clone(), texts(tokens, first)));
            continue;
        }
        // Rust: `suite: "...", part: "...", key: "...", title: "...", heading: "...", rows: &["...", ...]`.
        if name(i, "suite")
            && name(i + 2, "part")
            && name(i + 4, "key")
            && name(i + 6, "title")
            && name(i + 8, "heading")
            && name(i + 10, "rows")
            && let (Some(suite), Some(part), Some(key), Some(title), Some(heading)) = (
                text(i + 1),
                text(i + 3),
                text(i + 5),
                text(i + 7),
                text(i + 9),
            )
        {
            found.push(Table {
                suite,
                part,
                key,
                title,
                heading,
                rows: texts(tokens, i + 11),
            });
            continue;
        }
        // The others: `"suite", "part", "key", "title", "heading", NAME_ROWS`,
        // after NAME_ROWS was defined.
        if is_rows(list)
            && i >= 5
            && let (Some(suite), Some(part), Some(key), Some(title), Some(heading)) = (
                text(i - 5),
                text(i - 4),
                text(i - 3),
                text(i - 2),
                text(i - 1),
            )
        {
            let rows = lists
                .iter()
                .find(|(defined, _)| defined == list)
                .map(|(_, rows)| rows.clone())
                .ok_or_else(|| format!("`{list}` is used before it is defined"))?;
            used.push(list.clone());
            found.push(Table {
                suite,
                part,
                key,
                title,
                heading,
                rows,
            });
        }
    }
    if found.is_empty() || found.iter().any(|table| table.rows.is_empty()) {
        return Err(
            "no tables, or a table without rows: not a catalogue as this check reads one".into(),
        );
    }
    if let Some((unused, _)) = lists.iter().find(|(list, _)| !used.contains(list)) {
        return Err(format!("the rows `{unused}` are in no table"));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(source: &str, hash: bool) -> Vec<Table> {
        tables(&tokens(source, hash).unwrap()).unwrap()
    }

    #[test]
    fn every_shape_is_read() {
        let rust = r#"
            pub struct Table { pub key: &'static str, pub rows: &'static [&'static str] }
            const TABLES: &[Table] = &[Table {
                area: Area::Operation,
                suite: "kmip",
                part: "operations",
                key: "operations",
                title: "Operations",
                heading: "Operation", // a comment "with a string"
                rows: &["Activate", "PKCS#11"],
            }];
        "#;
        let c = r#"
            /* "not a row" */
            static const char *const OPERATION_ROWS[] = { "Activate", "PKCS#11", NULL };
            const table TABLES[] = {{AREA_OPERATION, "kmip", "operations", "operations", "Operations", "Operation", OPERATION_ROWS}};
        "#;
        let go = r#"
            var operationRows = []string{"Activate", "PKCS#11"}
            var tables = []table{{areaOperation, "kmip", "operations", "operations", "Operations", "Operation", operationRows}}
        "#;
        let java = r#"
            private static final List<String> OPERATION_ROWS = List.of("Activate", "PKCS#11");
            public static final List<Table> TABLES = List.of(
                new Table(Area.OPERATION, "kmip", "operations", "operations", "Operations", "Operation", OPERATION_ROWS));
        "#;
        let python = r#"
            """A docstring "with quotes"."""
            OPERATION_ROWS = (
                "Activate",
                "PKCS#11",  # a comment
            )
            TABLES = (Table(Area.OPERATION, "kmip", "operations", "operations", "Operations", "Operation", OPERATION_ROWS),)
        "#;
        let expected = vec![Table {
            suite: "kmip".into(),
            part: "operations".into(),
            key: "operations".into(),
            title: "Operations".into(),
            heading: "Operation".into(),
            rows: vec!["Activate".into(), "PKCS#11".into()],
        }];
        assert_eq!(read(rust, false), expected);
        assert_eq!(read(c, false), expected);
        assert_eq!(read(go, false), expected);
        assert_eq!(read(java, false), expected);
        assert_eq!(read(python, true), expected);
    }

    #[test]
    fn differences_are_named() {
        let table = |rows: &[&str]| Table {
            suite: "s".into(),
            part: "p".into(),
            key: "t".into(),
            title: "T".into(),
            heading: "H".into(),
            rows: rows.iter().map(|row| row.to_string()).collect(),
        };
        assert!(compare(&[table(&["a", "b"])], &[table(&["a", "b"])]).is_empty());
        assert_eq!(
            compare(&[table(&["a", "b"])], &[table(&["c", "a"])]),
            [
                "table `t` has no row `b`",
                "table `t` has a row `c` too many"
            ]
        );
        assert_eq!(
            compare(&[table(&["a", "b"])], &[table(&["b", "a"])]),
            ["table `t` has its rows in another order"]
        );
        let lone = "OPERATION_ROWS = (\"a\",)\n";
        assert!(tables(&tokens(lone, true).unwrap()).is_err());
    }

    #[test]
    fn a_page_warns_only_in_a_block() {
        let block = "> [!WARNING]\n> Its Constraints\n>\n> - and defaults.\n";
        assert!(warns(block));
        assert!(!warns(
            "> [!WARNING]\n> Its constraints.\n\nAnd defaults.\n"
        ));
        assert!(!warns("Its constraints and defaults.\n"));
    }

    #[test]
    fn the_catalogues_of_the_repository_are_read() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        problems(&root).unwrap();
    }
}
