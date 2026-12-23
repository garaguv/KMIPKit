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

use std::fs;
use std::path::Path;

/// The catalogue of each language; the first is the one the others are
/// compared with.
const CATALOGUES: [&str; 7] = [
    "verifications/rust/src/catalogue.rs",
    "verifications/c/catalogue.c",
    "verifications/go/catalogue.go",
    "verifications/java/src/main/java/io/github/kmipkit/verify/Catalogue.java",
    "verifications/csharp/KmipKit.Verify/Catalogue.cs",
    "verifications/python/src/kmipkit_verify/catalogue.py",
    "verifications/node/src/catalogue.ts",
];

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Text(String),
    Name(String),
}

#[derive(Debug, PartialEq)]
struct Table {
    key: String,
    title: String,
    heading: String,
    rows: Vec<String>,
}

/// What differs between the catalogues, one line each; empty if they agree.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let read = |file: &str| -> Result<Vec<Table>, String> {
        let path = root.join(file);
        let source = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        tables(&tokens(&source, file.ends_with(".py"))?).map_err(|e| format!("{file}: {e}"))
    };
    let reference = read(CATALOGUES[0])?;
    let mut found = Vec::new();
    for file in &CATALOGUES[1..] {
        found.extend(
            compare(&reference, &read(file)?)
                .into_iter()
                .map(|problem| format!("{file}: {problem} (compared with {})", CATALOGUES[0])),
        );
    }
    Ok(found)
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
        // Rust: `key: "...", title: "...", heading: "...", rows: &["...", ...]`.
        if name(i, "key")
            && name(i + 2, "title")
            && name(i + 4, "heading")
            && name(i + 6, "rows")
            && let (Some(key), Some(title), Some(heading)) = (text(i + 1), text(i + 3), text(i + 5))
        {
            found.push(Table {
                key,
                title,
                heading,
                rows: texts(tokens, i + 7),
            });
            continue;
        }
        // The others: `"key", "title", "heading", NAME_ROWS`, after NAME_ROWS
        // was defined.
        if is_rows(list)
            && i >= 3
            && let (Some(key), Some(title), Some(heading)) = (text(i - 3), text(i - 2), text(i - 1))
        {
            let rows = lists
                .iter()
                .find(|(defined, _)| defined == list)
                .map(|(_, rows)| rows.clone())
                .ok_or_else(|| format!("`{list}` is used before it is defined"))?;
            used.push(list.clone());
            found.push(Table {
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
                key: "operations",
                title: "Operations",
                heading: "Operation", // a comment "with a string"
                rows: &["Activate", "PKCS#11"],
            }];
        "#;
        let c = r#"
            /* "not a row" */
            static const char *const OPERATION_ROWS[] = { "Activate", "PKCS#11", NULL };
            const table TABLES[] = {{AREA_OPERATION, "operations", "Operations", "Operation", OPERATION_ROWS}};
        "#;
        let go = r#"
            var operationRows = []string{"Activate", "PKCS#11"}
            var tables = []table{{areaOperation, "operations", "Operations", "Operation", operationRows}}
        "#;
        let java = r#"
            private static final List<String> OPERATION_ROWS = List.of("Activate", "PKCS#11");
            public static final List<Table> TABLES = List.of(
                new Table(Area.OPERATION, "operations", "Operations", "Operation", OPERATION_ROWS));
        "#;
        let python = r#"
            """A docstring "with quotes"."""
            OPERATION_ROWS = (
                "Activate",
                "PKCS#11",  # a comment
            )
            TABLES = (Table(Area.OPERATION, "operations", "Operations", "Operation", OPERATION_ROWS),)
        "#;
        let expected = vec![Table {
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
    fn the_catalogues_of_the_repository_are_read() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        problems(&root).unwrap();
    }
}
