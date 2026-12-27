//! Whether every language has the common tests: one test for each case of
//! `tests/common/cases.txt`, under the name of the case
//! (`docs/testing.md#the-common-tests`), and none that no case names. It reads
//! the source of the tests, line by line, and runs nothing: what that does not
//! prove is in decision 0081.
//!
//! A case that runs against any server is a row of the verification programs, and
//! not a test of a package: its `verify` says the table and the row, and
//! `verifications.rs` looks for that row in every program (decision 0082).
//!
//! It also writes, in `docs/languages.md`, the cases that hold each row.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const LIST: &str = "tests/common/cases.txt";
const PAGE: &str = "docs/languages.md";
const TITLE: &str = "## The tests of each row\n";
const NOTES: &str = "## Notes\n";

/// Each language, by the name the list gives it, and the folders of its tests.
const LANGUAGES: [(&str, &[&str]); 8] = [
    (
        "rust",
        &[
            "crates/kmipkit/tests",
            "crates/kmipkit-agility/tests",
            "crates/kmipkit-probe/tests",
        ],
    ),
    (
        "c",
        &[
            "crates/kmipkit-ffi/tests",
            "crates/kmipkit-agility-ffi/tests",
        ],
    ),
    (
        "java",
        &["bindings/java/src/test", "bindings/java-agility/src/test"],
    ),
    (
        "csharp",
        &["bindings/csharp/tests", "bindings/csharp-agility/tests"],
    ),
    ("cpp", &["bindings/cpp/tests", "bindings/cpp-agility/tests"]),
    (
        "python",
        &["bindings/python/tests", "bindings/python-agility/tests"],
    ),
    ("go", &["bindings/go", "bindings/go-agility"]),
    (
        "node",
        &["bindings/node/tests", "bindings/node-agility/tests"],
    ),
];

/// What a build leaves among the sources.
const BUILT: [&str; 6] = ["node_modules", "target", "build", "bin", "obj", ".venv"];

/// How each language skips a test, or marks one to be skipped.
const SKIPS: [&str; 11] = [
    "#[ignore",
    "@Disabled",
    "assumeTrue(",
    "assumeFalse(",
    "Skip =",
    "Assert.Skip",
    "skipif(",
    ".skip(",
    "skip:",
    "t.Skip(",
    "t.Skipf(",
];

#[derive(Debug, Default)]
struct Case {
    name: String,
    rows: Vec<String>,
    server: String,
    /// The languages without it, each with the note that says why.
    except: BTreeMap<String, String>,
    /// The table and the row of the verification that a case for any server is.
    verify: Option<(String, String)>,
    does: bool,
    expects: bool,
    /// What its test has to name: the case, whose data it reads, or the file
    /// they are in.
    reads: Option<String>,
}

/// A test under the name of a case, and where it is.
#[derive(Debug, PartialEq)]
struct Test {
    name: String,
    file: String,
    fault: Option<&'static str>,
}

/// What is wrong, one line each; empty if every language has every case.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let read = |file: &str| fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"));
    let cases = cases(&read(LIST)?)?;
    let page = read(PAGE)?;
    let mut found = against_the_page(&cases, &page);
    found.extend(against_the_verification(
        &cases,
        &crate::verifications::reference(root)?,
    ));
    for (language, folders) in LANGUAGES {
        let mut tests = Vec::new();
        for folder in folders {
            walk(&root.join(folder), &mut |path, source| {
                let file = path
                    .strip_prefix(root)
                    .unwrap_or(path)
                    .display()
                    .to_string();
                tests.extend(of_file(&file, source, &cases));
            })?;
        }
        found.extend(compare(language, &cases, &tests));
    }
    if with_section(&page, &cases)? != page {
        found.push(format!(
            "{PAGE}: the tests of each row are not those of {LIST}: run `cargo xtask common-tests`"
        ));
    }
    Ok(found)
}

/// Writes the part of `docs/languages.md` that says the cases of each row.
pub fn run(root: &Path) -> Result<(), String> {
    let read = |file: &str| fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"));
    let page = with_section(&read(PAGE)?, &cases(&read(LIST)?)?)?;
    fs::write(root.join(PAGE), page).map_err(|e| format!("{PAGE}: {e}"))
}

fn cases(list: &str) -> Result<Vec<Case>, String> {
    let mut cases: Vec<Case> = Vec::new();
    for (index, line) in list.lines().enumerate() {
        let wrong = |what: &str| format!("{LIST}:{}: {what}", index + 1);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once(' ').ok_or_else(|| wrong("nothing said"))?;
        if key == "case" {
            let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
            if !value.chars().all(plain) || cases.iter().any(|case| case.name == value) {
                return Err(wrong("a name of a-z, 0-9 and _, of one case"));
            }
            cases.push(Case {
                name: value.into(),
                ..Case::default()
            });
            continue;
        }
        let case = cases.last_mut().ok_or_else(|| wrong("of no case"))?;
        match key {
            "row" => case.rows.push(value.into()),
            "server" if ["none", "any", "test"].contains(&value) => case.server = value.into(),
            "except" => {
                let (languages, note) = value.split_once(' ').ok_or_else(|| wrong("no note"))?;
                for language in languages.split(',') {
                    if !LANGUAGES.iter().any(|(name, _)| *name == language) {
                        return Err(wrong("not a language"));
                    }
                    case.except.insert(language.into(), note.into());
                }
            }
            "verify" => {
                let (table, row) = value.split_once(' ').ok_or_else(|| wrong("no row"))?;
                case.verify = Some((table.into(), row.into()));
            }
            "do" => case.does = true,
            "then" => case.expects = true,
            "data" => case.reads = Some(case.name.clone()),
            "file" => case.reads = value.rsplit('/').next().map(Into::into),
            _ => return Err(wrong("not something a case has")),
        }
    }
    let whole = |case: &&Case| {
        !(case.rows.is_empty() || case.server.is_empty())
            && case.does
            && case.expects
            && (case.server == "any") == case.verify.is_some()
    };
    match cases.iter().find(|case| !whole(case)) {
        Some(case) => Err(format!(
            "{LIST}: `{}` needs `row`, `server`, `do` and `then`, and `verify` if and only if the server is any",
            case.name
        )),
        None => Ok(cases),
    }
}

/// The rows and the notes that the cases name and the page does not have.
fn against_the_page(cases: &[Case], page: &str) -> Vec<String> {
    let mut found = Vec::new();
    for case in cases {
        for row in &case.rows {
            let starts = |line: &&str| {
                line.strip_prefix("| ")
                    .is_some_and(|cell| cell.starts_with(row.as_str()))
            };
            if page.lines().filter(starts).count() != 1 {
                found.push(format!(
                    "{LIST}: `{}`: not one row of {PAGE} starts with `{row}`",
                    case.name
                ));
            }
        }
        for (language, note) in &case.except {
            if !page.contains(&format!("\n- **({note})**")) {
                found.push(format!(
                    "{LIST}: `{}`: {PAGE} has no note ({note}), which says why {language} has not it",
                    case.name
                ));
            }
        }
    }
    found
}

/// The rows of the verification that the cases name and its catalogue does not
/// have.
fn against_the_verification(cases: &[Case], tables: &[crate::verifications::Table]) -> Vec<String> {
    let mut found = Vec::new();
    for case in cases {
        if let Some((key, row)) = &case.verify
            && !tables
                .iter()
                .any(|table| table.key == *key && table.rows.contains(row))
        {
            found.push(format!(
                "{LIST}: `{}`: the verification has no row `{row}` in `{key}`",
                case.name
            ));
        }
    }
    found
}

pub(crate) fn walk(folder: &Path, visit: &mut impl FnMut(&Path, &str)) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("{}: {e}", folder.display());
    let mut entries = fs::read_dir(folder)
        .map_err(fail)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(fail)?;
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            if !BUILT.iter().any(|built| path.ends_with(built)) {
                walk(&path, visit)?;
            }
        } else if let Ok(source) = fs::read_to_string(&path) {
            visit(&path, &source);
        }
    }
    Ok(())
}

/// The tests of `file` that have the name of a case.
fn of_file(file: &str, source: &str, cases: &[Case]) -> Vec<Test> {
    let extension = file.rsplit('.').next().unwrap_or_default();
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let indent: Vec<usize> = source
        .lines()
        .map(|line| line.len() - line.trim_start().len())
        .collect();
    let starts: Vec<(usize, String)> = lines
        .iter()
        .enumerate()
        .filter_map(|(at, line)| Some((at, name_of(extension, line)?)))
        .collect();
    let mut tests = Vec::new();
    for (at, name) in &starts {
        // It ends at the first line as far left as its own: the brace that
        // closes it or, in Python, what follows. One that opens it does not.
        let last =
            |line: &usize| indent[*line] <= indent[*at] && !["", "{"].contains(&lines[*line]);
        let end = (at + 1..lines.len()).find(last).unwrap_or(lines.len());
        // The attributes over a test are its own, and not of the one before.
        let above = lines[..*at]
            .iter()
            .rev()
            .take_while(|line| line.starts_with(['#', '@', '[']))
            .count();
        let marks = lines[at - above..*at].join(" ");
        let marked = match extension {
            "rs" => marks.contains("test]") || marks.contains("test("),
            "java" => marks.contains("Test"),
            "cs" => marks.contains("[Fact") || marks.contains("[Theory"),
            // Defined, and called.
            "c" => {
                let called = |line: &&&str| line.contains(&format!("common_{name}("));
                lines.iter().filter(called).count() > 1
            }
            _ => true,
        };
        let body = &lines[at - above..end];
        let skipped = |line: &&str| SKIPS.iter().any(|skip| line.contains(skip));
        let reads = cases
            .iter()
            .find(|case| case.name == *name)
            .and_then(|case| case.reads.as_deref());
        let quoted = |line: &&str| {
            reads.is_none_or(|text| {
                line.match_indices(text).any(|(start, _)| {
                    line[..start].ends_with(['"', '\'', '/'])
                        && line[start + text.len()..].starts_with(['"', '\''])
                })
            })
        };
        tests.push(Test {
            name: name.clone(),
            file: file.into(),
            fault: if !marked {
                Some("is not run as a test")
            } else if body.iter().any(skipped) {
                Some("is skipped, or can be")
            } else if !lines.iter().any(quoted) {
                Some("does not read the data of the list")
            } else {
                None
            },
        });
    }
    tests
}

/// The case that the test starting in `line` is of.
fn name_of(extension: &str, line: &str) -> Option<String> {
    let after = |start: &str| line.split_once(start).map(|(_, rest)| rest);
    let word = |rest: &str| {
        rest.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or_default()
            .to_string()
    };
    // As it is: `item_read`; or as `ItemRead`.
    let camel = |rest: &str| {
        let mut name = String::new();
        for c in word(rest).chars() {
            if c.is_ascii_uppercase() && !name.is_empty() {
                name.push('_');
            }
            name.push(c.to_ascii_lowercase());
        }
        name
    };
    let is = |found: bool| found.then_some(());
    match extension {
        "rs" => {
            is(line.starts_with("fn ") || line.starts_with("async fn "))?;
            after("fn common_").map(word)
        }
        "c" => {
            is(line.starts_with("static void ") && !line.ends_with(';'))?;
            after("void common_").map(word)
        }
        "cpp" | "hpp" => line.strip_prefix("{\"common_").map(word),
        "py" => {
            is(line.starts_with("def ") || line.starts_with("async def "))?;
            after("def test_common_").map(word)
        }
        "go" => line.strip_prefix("func TestCommon").map(camel),
        "ts" => {
            is(line.starts_with("test"))?;
            after("('common_").map(word)
        }
        "java" => after("void common").map(camel),
        "cs" => {
            is(line.starts_with("public "))?;
            after(" Common")
                .filter(|rest| rest.contains('('))
                .map(camel)
        }
        _ => None,
    }
}

fn compare(language: &str, cases: &[Case], tests: &[Test]) -> Vec<String> {
    let mut found = Vec::new();
    for case in cases {
        let of: Vec<&Test> = tests.iter().filter(|test| test.name == case.name).collect();
        if case.verify.is_some() {
            for test in of {
                found.push(format!(
                    "{}: `{}` runs against any server: it is a row of the verification, and not a test here",
                    test.file, case.name
                ));
            }
            continue;
        }
        let excepted = case.except.contains_key(language);
        match of[..] {
            [] if !excepted => found.push(format!("{language}: no test of `{}`", case.name)),
            [test] if excepted => found.push(format!(
                "{}: a test of `{}`, which {LIST} says {language} cannot have",
                test.file, case.name
            )),
            [_, second, ..] => found.push(format!(
                "{}: `{}` is there twice in {language}",
                second.file, case.name
            )),
            _ => {}
        }
    }
    for test in tests {
        if !cases.iter().any(|case| case.name == test.name) {
            found.push(format!("{}: `{}` is not in {LIST}", test.file, test.name));
        } else if let Some(fault) = test.fault {
            found.push(format!("{}: `{}` {fault}", test.file, test.name));
        }
    }
    found
}

/// `page` with its part of the tests of each row, before the notes.
fn with_section(page: &str, cases: &[Case]) -> Result<String, String> {
    let notes = page
        .find(NOTES)
        .ok_or_else(|| format!("{PAGE} has no notes"))?;
    let start = page.find(TITLE).unwrap_or(notes);
    let mut rows: Vec<(usize, &str, Vec<String>)> = Vec::new();
    for case in cases {
        for row in &case.rows {
            let at = page.find(&format!("\n| {row}")).unwrap_or(usize::MAX);
            let name = format!("`{}`", case.name);
            match rows.iter_mut().find(|(place, _, _)| *place == at) {
                Some((_, _, names)) => names.push(name),
                None => rows.push((at, row, vec![name])),
            }
        }
    }
    rows.sort();
    let mut section = format!(
        "{TITLE}\n<!-- Written by `cargo xtask common-tests` from tests/common/cases.txt. -->\n\n\
         The [common tests](testing.md#the-common-tests) are the same in the eight languages, \
         under the same name.\nThose that any server will do for are checks of the eight \
         [verification programs](../verifications/README.md).\nThese hold these rows; what the \
         others say, each language tests in its own way.\n\n"
    );
    for (_, row, names) in rows {
        section += &format!("- {row}: {}.\n", names.join(", "));
    }
    Ok(format!("{}{section}\n{}", &page[..start], &page[notes..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "case a_b\nrow A row\nserver none\nexcept c 7\ndo x\nthen y\ndata 1 2\n";

    #[test]
    fn a_test_is_found_in_the_form_of_each_language() {
        let cases = cases(ONE).unwrap();
        for (file, source) in [
            (
                "a.rs",
                "#[test]\nfn common_a_b() {\n    rows(\"a_b\");\n}\n#[ignore]",
            ),
            ("a.java", "@Test\nvoid commonAB() {\n rows(\"a_b\");"),
            (
                "a.cs",
                "[Fact]\npublic async Task CommonAB()\n{\n Rows(\"a_b\");\n}\n[Fact(Skip = 1)]",
            ),
            (
                "a.py",
                "def test_common_a_b() -> None:\n rows(\"a_b\")\n\n@skipif(1)",
            ),
            ("a.go", "func TestCommonAB(t *testing.T) {\n rows(\"a_b\")"),
            ("a.ts", "test('common_a_b', () => {\n rows('a_b');"),
            ("a.cpp", "{\"common_a_b\", [&] {\n rows(\"a_b\");"),
            (
                "a.c",
                "static void common_a_b(void)\n rows(\"a_b\");\n common_a_b();",
            ),
        ] {
            let tests = of_file(file, source, &cases);
            let right = Test {
                name: "a_b".into(),
                file: file.into(),
                fault: None,
            };
            assert_eq!(tests, [right], "{file}");
        }
    }

    #[test]
    fn a_test_that_proves_nothing_is_told() {
        let cases = cases(ONE).unwrap();
        for (file, source, fault) in [
            (
                "a.rs",
                "#[test]\n#[ignore = \"x\"]\nfn common_a_b() {\n\"a_b\"",
                "is skipped, or can be",
            ),
            (
                "a.go",
                "func TestCommonAB(t *testing.T) {\n \"a_b\"\n t.Skip()",
                "is skipped, or can be",
            ),
            (
                "a.ts",
                "test.skip('common_a_b', () => {\n'a_b'",
                "is skipped, or can be",
            ),
            ("a.rs", "fn common_a_b() {\n\"a_b\"", "is not run as a test"),
            (
                "a.c",
                "static void common_a_b(void)\n\"a_b\"",
                "is not run as a test",
            ),
            (
                "a.py",
                "def test_common_a_b():\n pass",
                "does not read the data of the list",
            ),
        ] {
            assert_eq!(
                of_file(file, source, &cases)[0].fault,
                Some(fault),
                "{source}"
            );
        }
    }

    #[test]
    fn what_is_missing_too_many_or_twice_is_named() {
        let cases = cases(ONE).unwrap();
        let test = |name: &str| Test {
            name: name.into(),
            file: "f".into(),
            fault: None,
        };
        assert!(compare("go", &cases, &[test("a_b")]).is_empty());
        assert!(compare("c", &cases, &[]).is_empty());
        assert_eq!(compare("go", &cases, &[]), ["go: no test of `a_b`"]);
        assert_eq!(compare("c", &cases, &[test("a_b")]).len(), 1);
        assert_eq!(compare("go", &cases, &[test("a_b"), test("a_b")]).len(), 1);
        assert_eq!(compare("c", &cases, &[test("other")]).len(), 1);
    }

    #[test]
    fn the_rows_and_the_notes_are_those_of_the_page() {
        let cases = cases(ONE).unwrap();
        let page = "| A row | x |\n\n## Notes\n\n- **(7)** why\n";
        assert!(against_the_page(&cases, page).is_empty());
        assert_eq!(against_the_page(&cases, "| Another | x |\n").len(), 2);
        let written = with_section(page, &cases).unwrap();
        assert!(written.contains("- A row: `a_b`.\n\n## Notes\n"));
        assert_eq!(with_section(&written, &cases).unwrap(), written);
    }
}
