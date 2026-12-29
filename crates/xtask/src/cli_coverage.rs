//! Whether `docs/cli/coverage.md` says of every row of `docs/languages.md`
//! which command does it. Part of `cargo xtask check`:
//!
//! - the rows of both pages are the same, in the same order and with the same
//!   words, but for the notes and the links;
//! - each names a command that has a section in the pages of the command line,
//!   or an option, or says that it is not for a command line, and why;
//! - what it says is to come is not there yet.
//!
//! That the sections are those of the commands there are is a test of the crate
//! `kmipkit-cli`.

use std::fs;
use std::path::Path;

const REGISTRY: &str = "docs/languages.md";
const PAGE: &str = "docs/cli/coverage.md";
const GUIDE: &str = "docs/cli.md";
const PAGES: &str = "docs/cli";

/// What begins the cell of a row that no command does.
const NOT: &str = "Not for a command line:";

/// What is before a command that is to be written.
const TO_COME: &str = "To come: ";

/// A row: the heading it is under, its text and its second cell.
struct Row {
    under: String,
    what: String,
    with: String,
}

pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let read = |path: &str| fs::read_to_string(root.join(path)).map_err(|e| format!("{path}: {e}"));
    let mut guide = read(GUIDE)?;
    let folder = fs::read_dir(root.join(PAGES)).map_err(|e| format!("{PAGES}: {e}"))?;
    for page in folder {
        let path = page.map_err(|e| format!("{PAGES}: {e}"))?.path();
        if !path.ends_with("coverage.md") {
            guide.push_str(&fs::read_to_string(&path).map_err(|e| format!("{path:?}: {e}"))?);
        }
    }
    let found = check(&read(REGISTRY)?, &read(PAGE)?, &guide)?;
    Ok(found.into_iter().map(|p| format!("{PAGE}: {p}")).collect())
}

fn check(registry: &str, page: &str, guide: &str) -> Result<Vec<String>, String> {
    let is = rows(registry, |header| header.contains("| Rust | C | Java |"));
    let said = rows(page, |header| header.starts_with("| What | With |"));
    if is.is_empty() || said.is_empty() {
        return Err(format!("no row is found in {REGISTRY} or in {PAGE}"));
    }
    let mut found = Vec::new();
    let same = |one: &Row, other: &Row| one.under == other.under && one.what == other.what;
    for row in is.iter().filter(|row| !said.iter().any(|of| same(row, of))) {
        found.push(format!(
            "lacks a row of {REGISTRY}: {}: {}",
            row.under, row.what
        ));
    }
    for row in said.iter().filter(|row| !is.iter().any(|of| same(row, of))) {
        found.push(format!(
            "{REGISTRY} has no such row: {}: {}",
            row.under, row.what
        ));
    }
    if found.is_empty() && !is.iter().zip(&said).all(|(one, other)| same(one, other)) {
        found.push(format!("its rows are not in the order of {REGISTRY}"));
    }
    if is.len() != said.len() && found.is_empty() {
        found.push(format!(
            "has {} rows, and {REGISTRY} {}",
            said.len(),
            is.len()
        ));
    }
    let commands: Vec<&str> = guide
        .lines()
        .filter_map(|line| line.trim_start_matches('#').strip_prefix(" `kmipkit "))
        .filter_map(|line| line.strip_suffix('`'))
        .collect();
    let is_there = |name: &str| {
        if let Some(command) = name.strip_prefix("kmipkit ") {
            commands.iter().any(|of| {
                of.strip_prefix(command)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
            })
        } else if name.starts_with("--") {
            let flag = name.split(' ').next().unwrap_or(name);
            guide.contains(&format!("`{flag}"))
        } else {
            true
        }
    };
    for row in &said {
        let why = row.with.strip_prefix(NOT);
        if why.is_some_and(|why| why.trim().is_empty()) {
            found.push(format!("does not say why: {}", row.what));
        }
        let (now, later) = row.with.split_once(TO_COME).unwrap_or((&row.with, ""));
        for name in names(now).filter(|name| !is_there(name)) {
            found.push(format!("names {name}, which no page says: {}", row.what));
        }
        if !later.is_empty() && names(later).all(is_there) {
            found.push(format!("says to come of what is there: {}", row.what));
        }
        if row.with.is_empty() {
            found.push(format!("says nothing of {}", row.what));
        }
    }
    Ok(found)
}

/// The commands and options a text names: what is between backticks, which is
/// every second piece.
fn names(text: &str) -> impl Iterator<Item = &str> {
    text.split('`').skip(1).step_by(2)
}

/// The rows of the tables whose header `is_one`, without their notes and links.
fn rows(page: &str, is_one: impl Fn(&str) -> bool) -> Vec<Row> {
    let (mut rows, mut under, mut inside) = (Vec::new(), String::new(), false);
    for line in page.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            under = heading.into();
        }
        if !line.starts_with('|') {
            inside = false;
        } else if is_one(line) {
            inside = true;
        } else if inside && !line.starts_with("|---") {
            let mut cells = line.trim_matches('|').splitn(2, '|');
            let what = plain(cells.next().unwrap_or_default());
            let with = cells.next().unwrap_or_default().trim().to_string();
            rows.push(Row {
                under: under.clone(),
                what,
                with,
            });
        }
    }
    rows
}

/// The text of a cell, without the notes (`[(1)](#notes)`) nor where its links
/// go, which is not the same from the two pages.
fn plain(cell: &str) -> String {
    let mut text = String::new();
    let mut rest = cell;
    while let Some((before, after)) = rest.split_once('[') {
        text.push_str(before);
        let Some((shown, after)) = after.split_once("](") else {
            text.push('[');
            rest = after;
            continue;
        };
        let after = after.split_once(')').map_or("", |(_, after)| after);
        if !shown.starts_with('(') {
            text.push_str(shown);
        }
        rest = after;
    }
    text.push_str(rest);
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGISTRY: &str = "# What\n\n## Keys\n\n| Keys | Rust | C | Java |\n|---|:-:|:-:|:-:|\n\
        | Making [one](a.md) [(1)](#notes) [(2)](#notes) | x | x | x |\n| Hooks | x | x | x |\n\n\
        | Other | Table |\n|---|---|\n| no | row |\n";
    const GUIDE: &str = "## `kmipkit key create`\n\n`--name NAME` is its name.\n";
    const PAGE: &str = "## Keys\n\n| What | With |\n|---|---|\n\
        | Making one | `kmipkit key create` with `--name` |\n\
        | Hooks | Not for a command line: they are code |\n";

    fn found(page: &str) -> Vec<String> {
        check(REGISTRY, page, GUIDE).unwrap()
    }

    #[test]
    fn the_rows_are_those_of_the_registry() {
        assert_eq!(found(PAGE), Vec::<String>::new());
        let lacks = found(&PAGE.replace("| Hooks", "| Hook"));
        assert_eq!(lacks.len(), 2, "{lacks:?}");
        assert!(lacks[0].contains("lacks a row") && lacks[1].contains("no such row"));
    }

    #[test]
    fn each_row_has_a_command_there_is_or_why_not() {
        let unknown = found(&PAGE.replace("key create", "key invent"));
        assert!(
            unknown[0].contains("names kmipkit key invent"),
            "{unknown:?}"
        );
        let option = found(&PAGE.replace("--name", "--colour"));
        assert!(option[0].contains("names --colour"), "{option:?}");
        let to_come = PAGE.replace(
            "| `kmipkit key create` with `--name`",
            "| To come: `kmipkit key invent`",
        );
        assert_eq!(found(&to_come), Vec::<String>::new());
        let done = found(&to_come.replace("key invent", "key create"));
        assert!(done[0].contains("to come of what is there"), "{done:?}");
        let silent = found(&PAGE.replace("they are code", ""));
        assert!(!silent.is_empty());
    }
}
