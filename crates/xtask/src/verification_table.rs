//! `cargo xtask verification-table [--check] [--add DIR [--from TEXT]]`: the page
//! that says which checks have passed against a real server, and in which
//! languages (`docs/verification-table.md`).
//!
//! What it says is in `verifications/results/`: a file for each server, with the
//! last date each check passed in each language, and `runs.csv`, with the runs
//! they are of. `--add` reads the reports of a run, one folder for each language
//! as `cargo xtask verify` leaves them, and adds what passed; `cargo xtask verify
//! --keep` does it by itself. Nothing is taken away while the check exists: a
//! check that passed has passed, and its date says when.
//!
//! A check of an older report counts if it is the one of today: the same
//! table, row and name, and the same requests (what the report says it sent),
//! which are kept with the dates. One that asks for another thing since is another
//! check: what it had is taken away when the page is written.
//!
//! Only the servers of [`PUBLISHED`] are kept, whose pages in `docs/interop` have
//! every check, and of them nothing of the suites of [`NOT_KEPT`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::check_comments::checks_file::Row;
use crate::check_comments::{self, only_rust};
use crate::csv;
use crate::server_pages::{numbered_headings, replace_between};
use crate::verifications::{self, Table};
use crate::verify::Language;

const PAGE: &str = "docs/verification-table.md";
const RESULTS: &str = "verifications/results";
const RUNS: &str = "runs.csv";
const RUN: [&str; 5] = ["server", "date", "kmipkit", "languages", "from"];
const BEGIN: &str = "<!-- What follows is written by `cargo xtask verification-table`. -->";
const END: &str = "<!-- End of the table of the verifications. -->";
const ENDING: &str = "-results.md";

/// The servers whose results may be here, whatever their version: every check of
/// them is published in their pages. The servers of this repository are not of
/// them: they say nothing of a KMS.
const PUBLISHED: [&str; 5] = [
    "cosmian-kms-",
    "keytend-kmip-server-",
    "pqctoday-kmip-",
    "pykmip-",
    "utimaco-eskm-",
];

/// The suites whose results are not kept: what `security` finds is for the maker
/// of the server, and the pages have only how many cases of `oasis` pass.
const NOT_KEPT: [&str; 2] = ["security", "oasis"];

/// How the page names each language, in the order of [`Language::ALL`].
const NAMES: [&str; 8] = ["Rust", "C", "Java", "C#", "C++", "Python", "Go", "Node.js"];

/// A check, by its table, its row, its name and what it sends.
type Check = (String, String, String, String);
/// The last date it passed in each language: empty if it never did.
type Dates = [String; 8];
/// The checks that passed against each server.
type Passed = BTreeMap<String, BTreeMap<Check, Dates>>;

/// A run against a server, or several of one day.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Run {
    server: String,
    date: String,
    kmipkit: String,
    languages: Vec<usize>,
    from: String,
}

pub fn run(root: &Path, arguments: &[String]) -> Result<(), String> {
    let usage = "usage: cargo xtask verification-table [--check | --add DIR [--from TEXT]]";
    match arguments {
        [] => {
            let (passed, runs) = read(root)?;
            save(root, &passed, &runs)?;
            write_page(root, false)
        }
        [check] if check == "--check" => write_page(root, true),
        [add, folder] if add == "--add" => add_reports(root, Path::new(folder), "by hand"),
        [add, folder, from, text] if add == "--add" && from == "--from" => {
            add_reports(root, Path::new(folder), text)
        }
        _ => Err(usage.into()),
    }
}

// --- What a run leaves -------------------------------------------------------------------

/// Adds what passed in the reports of `folder`, `<language>/<server>-results.md`,
/// and writes the page.
pub(crate) fn add_reports(root: &Path, folder: &Path, from: &str) -> Result<(), String> {
    let tables = verifications::reference(root)?;
    let today = rows(root)?;
    let (mut passed, mut runs) = read(root)?;
    let mut added = 0;
    for (at, language) in Language::ALL.iter().enumerate() {
        let Ok(files) = fs::read_dir(folder.join(language.key())) else {
            continue;
        };
        for file in files {
            let path = file
                .map_err(|e| format!("{}: {e}", folder.display()))?
                .path();
            let name = path.file_name().and_then(|name| name.to_str());
            let Some(server) = name.and_then(|name| name.strip_suffix(ENDING)) else {
                continue;
            };
            is_published(server)?;
            let wrong = |e: String| format!("{}: {e}", path.display());
            let text = fs::read_to_string(&path).map_err(|e| wrong(e.to_string()))?;
            let report = Report::read(&text, &tables).map_err(wrong)?;
            let of_server = passed.entry(server.to_owned()).or_default();
            let (mut kept, mut other) = (0, 0);
            for check in &report.passed {
                let Some(row) = report.today(check, &today) else {
                    other += 1;
                    continue;
                };
                if is_not_kept(&row.table) {
                    continue;
                }
                let dates = of_server.entry(key(row)).or_default();
                if dates[at] < report.date {
                    dates[at].clone_from(&report.date);
                }
                kept += 1;
            }
            println!(
                "{} against {server}, {}: {kept} checks passed; {other} more are not checks of today",
                language.key(),
                report.date
            );
            added += kept;
            let same = |run: &&mut Run| {
                (&run.server, &run.date, &run.kmipkit, &run.from)
                    == (
                        &server.to_owned(),
                        &report.date,
                        &report.kmipkit,
                        &from.to_owned(),
                    )
            };
            match runs.iter_mut().find(same) {
                Some(run) if run.languages.contains(&at) => {}
                Some(run) => {
                    run.languages.push(at);
                    run.languages.sort_unstable();
                }
                None => runs.push(Run {
                    server: server.to_owned(),
                    date: report.date.clone(),
                    kmipkit: report.kmipkit.clone(),
                    languages: vec![at],
                    from: from.to_owned(),
                }),
            }
        }
    }
    if added == 0 {
        return Err(format!(
            "{}: no report in it has a check that passed (a folder for each language, with `<server>{ENDING}`)",
            folder.display()
        ));
    }
    save(root, &passed, &runs)?;
    write_page(root, false)
}

/// Whether the results of a check are not kept.
fn is_not_kept(table: &str) -> bool {
    NOT_KEPT.iter().any(|suite| table.starts_with(suite))
}

/// Whether what passed against `server` may be published here.
fn is_published(server: &str) -> Result<(), String> {
    let name = PUBLISHED.iter().find_map(|name| server.strip_prefix(name));
    if name.is_some_and(|version| version.starts_with(|c: char| c.is_ascii_digit())) {
        return Ok(());
    }
    Err(format!(
        "the results of `{server}` are not kept here: only those of a server that has its page in \
         docs/interop, as `cosmian-kms-5.31.0` (PUBLISHED, in crates/xtask/src/verification_table.rs)"
    ))
}

/// What a report says.
#[derive(Debug, Default)]
struct Report {
    date: String,
    kmipkit: String,
    passed: Vec<Row>,
}

impl Report {
    fn read(text: &str, tables: &[Table]) -> Result<Report, String> {
        let first = text
            .lines()
            .find(|line| line.contains("Written by `kmipkit-verify"))
            .ok_or("it does not say who wrote it")?;
        let after = |mark: &str| {
            let rest = first.split_once(mark).map(|(_, rest)| rest)?;
            rest.split([' ', ',']).next().map(str::to_owned)
        };
        let mut report = Report {
            date: after(", on ").ok_or("it does not say when it was written")?,
            kmipkit: after("with KMIPKit ").ok_or("it does not say the version of KMIPKit")?,
            passed: Vec::new(),
        };
        let (start, _) = numbered_headings(text)
            .into_iter()
            .find(|(_, title)| title == "Every check")
            .ok_or("it has no `Every check`")?;
        let (mut table, mut row) = (String::new(), String::new());
        // The check whose configurations come next.
        let mut open: Option<Row> = None;
        for line in text[start..].lines() {
            if let Some(title) = line.strip_prefix("### ") {
                let known = tables.iter().find(|table| table.title == title);
                table = known.map_or_else(String::new, |table| table.key.clone());
            } else if let Some(rest) = line.strip_prefix("- **") {
                row = rest.split("**").next().unwrap_or_default().to_owned();
            } else if let Some(rest) = line.strip_prefix("    - *") {
                let Some((check, rest)) = rest.split_once('*') else {
                    return Err(format!("a check without its name: {line}"));
                };
                let sent = rest
                    .split_once(". Sent: ")
                    .or_else(|| rest.split_once("Sent: "));
                let sent = sent.map_or("", |(_, sent)| sent.strip_suffix('.').unwrap_or(sent));
                let check = Row {
                    table: table.clone(),
                    row: row.clone(),
                    check: check.to_owned(),
                    sent: unescaped(sent),
                };
                open = None;
                if rest.starts_with(": pass") {
                    report.passed.push(check);
                } else {
                    open = Some(check);
                }
            } else if let Some(rest) = line.strip_prefix("        - ")
                && !rest.starts_with("noted: ")
                && rest
                    .split_once(": ")
                    .is_some_and(|(_, what)| what.starts_with("pass"))
            {
                // Once, whatever the configurations it passed in.
                report.passed.extend(open.take());
            }
        }
        Ok(report)
    }

    /// The check of today that `check` is.
    fn today<'a>(&self, check: &Row, today: &'a [Row]) -> Option<&'a Row> {
        let mut named = today.iter().filter(|row| {
            (&row.row, &row.check, &row.sent) == (&check.row, &check.check, &check.sent)
        });
        // A table that has another title now: by the row and the name alone.
        if check.table.is_empty() {
            let found = named.next();
            return found.filter(|_| named.next().is_none());
        }
        named.find(|row| row.table == check.table)
    }
}

/// A text as it was before a report escaped it.
fn unescaped(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            c => out.push(c),
        }
    }
    out
}

// --- The files ---------------------------------------------------------------------------

/// Every check there is, in the order of the catalogue.
fn rows(root: &Path) -> Result<Vec<Row>, String> {
    let tables = verifications::reference(root)?;
    let mut rows: Vec<Row> = check_comments::entries(root)?
        .into_iter()
        .flat_map(|entry| entry.rows)
        .collect();
    let place = |row: &Row| {
        let table = tables.iter().position(|table| table.key == row.table)?;
        let of = tables[table]
            .rows
            .iter()
            .position(|name| *name == row.row)?;
        Some((table, of))
    };
    if let Some(lost) = rows.iter().find(|row| place(row).is_none()) {
        return Err(format!(
            "{}: no table `{}` with a row `{}`",
            check_comments::LIST,
            lost.table,
            lost.row
        ));
    }
    rows.sort_by_key(place);
    Ok(rows)
}

fn key(row: &Row) -> Check {
    let Row {
        table,
        row,
        check,
        sent,
    } = row;
    [table, row, check, sent].map(String::clone).into()
}

fn header() -> Vec<&'static str> {
    let languages = Language::ALL.iter().map(|language| language.key());
    ["table", "row", "check", "sent"]
        .into_iter()
        .chain(languages)
        .collect()
}

fn read(root: &Path) -> Result<(Passed, Vec<Run>), String> {
    let folder = root.join(RESULTS);
    let mut passed = Passed::new();
    let mut runs = Vec::new();
    let Ok(files) = fs::read_dir(&folder) else {
        return Ok((passed, runs));
    };
    for file in files {
        let path = file.map_err(|e| format!("{RESULTS}: {e}"))?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        let Some(server) = name.strip_suffix(".csv") else {
            continue;
        };
        let wrong = |e: String| format!("{RESULTS}/{name}: {e}");
        let text = fs::read_to_string(&path).map_err(|e| wrong(e.to_string()))?;
        if name == RUNS {
            for row in csv::read(&text, &RUN).map_err(wrong)? {
                let languages: Option<Vec<usize>> = row[3]
                    .split(' ')
                    .map(|key| {
                        Language::ALL
                            .iter()
                            .position(|language| language.key() == key)
                    })
                    .collect();
                runs.push(Run {
                    server: row[0].clone(),
                    date: row[1].clone(),
                    kmipkit: row[2].clone(),
                    languages: languages.ok_or_else(|| wrong(format!("a language of {row:?}")))?,
                    from: row[4].clone(),
                });
            }
            continue;
        }
        is_published(server).map_err(wrong)?;
        let of_server = passed.entry(server.to_owned()).or_default();
        for row in csv::read(&text, &header()).map_err(wrong)? {
            let [table, name, check, sent, dates @ ..] = row.as_slice() else {
                return Err(wrong(format!("not a check: {row:?}")));
            };
            let dates: Dates = dates.to_vec().try_into().expect("the width of the header");
            let check = [table, name, check, sent].map(String::clone);
            of_server.insert(check.into(), dates);
        }
    }
    Ok((passed, runs))
}

fn save(root: &Path, passed: &Passed, runs: &[Run]) -> Result<(), String> {
    let today = rows(root)?;
    let folder = root.join(RESULTS);
    let write = |name: &str, text: String| {
        fs::write(folder.join(name), text).map_err(|e| format!("{RESULTS}/{name}: {e}"))
    };
    fs::create_dir_all(&folder).map_err(|e| format!("{RESULTS}: {e}"))?;
    for (server, checks) in passed {
        let lines = today.iter().filter_map(|row| {
            let dates = checks.get(&key(row))?;
            let check: [String; 4] = key(row).into();
            Some(check.into_iter().chain(dates.iter().cloned()).collect())
        });
        let lines: Vec<Vec<String>> = lines.collect();
        if lines.len() < checks.len() {
            let gone = checks.len() - lines.len();
            println!("{server}: {gone} results are not of a check of today, and are taken away");
        }
        write(&format!("{server}.csv"), csv::write(&header(), &lines))?;
    }
    let mut runs = runs.to_vec();
    runs.sort();
    let lines = runs.iter().map(|run| {
        let languages = run.languages.iter().map(|at| Language::ALL[*at].key());
        let languages = languages.collect::<Vec<_>>().join(" ");
        vec![
            run.server.clone(),
            run.date.clone(),
            run.kmipkit.clone(),
            languages,
            run.from.clone(),
        ]
    });
    write(RUNS, csv::write(&RUN, &lines.collect::<Vec<_>>()))
}

// --- The page ----------------------------------------------------------------------------

fn write_page(root: &Path, check: bool) -> Result<(), String> {
    let page = fs::read_to_string(root.join(PAGE)).map_err(|e| format!("{PAGE}: {e}"))?;
    let (passed, runs) = read(root)?;
    let rows = rows(root)?;
    for (server, checks) in &passed {
        for check in checks.keys() {
            if !rows.iter().any(|row| key(row) == *check) {
                let (table, row, check, _) = check;
                return Err(format!(
                    "{RESULTS}/{server}.csv: there is no check `{check}` of `{row}` in `{table}` that \
                     sends that. Run `cargo xtask verification-table`, which takes it away."
                ));
            }
        }
        if !runs.iter().any(|run| run.server == *server) {
            return Err(format!("{RESULTS}/{RUNS}: no run against {server}"));
        }
    }
    let body = body(
        root,
        &rows,
        &verifications::reference(root)?,
        &passed,
        &runs,
    );
    let wanted = replace_between(&page, BEGIN, END, &body).map_err(|e| format!("{PAGE}: {e}"))?;
    if wanted == page {
        println!("verification-table: {PAGE} is as {RESULTS} says");
        return Ok(());
    }
    if check {
        return Err(format!(
            "{PAGE} is not as {RESULTS} and {} make it. Run `cargo xtask verification-table`.",
            check_comments::LIST
        ));
    }
    fs::write(root.join(PAGE), wanted).map_err(|e| format!("{PAGE}: {e}"))?;
    println!("wrote {PAGE}");
    Ok(())
}

/// The letters of a server: `C5.31` for `cosmian-kms-5.31.0`. The version may have a `-` of its own,
/// as `0.10.0-rc.1`.
fn letters(server: &str) -> String {
    let version = server
        .split_once(|c: char| c.is_ascii_digit())
        .map_or("", |(name, _)| &server[name.len()..]);
    let version: Vec<&str> = version.split('.').take(2).collect();
    let first = server
        .chars()
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    format!("{first}{}", version.join("."))
}

/// The name of a server, with a link to its page if it has one.
fn called(root: &Path, server: &str) -> String {
    let page = format!("docs/interop/{server}.md");
    let text = fs::read_to_string(root.join(page)).unwrap_or_default();
    match text.lines().next().and_then(|line| line.strip_prefix("# ")) {
        Some(title) => format!("[{title}](interop/{server}.md)"),
        None => server.replace('-', " "),
    }
}

fn body(root: &Path, rows: &[Row], tables: &[Table], passed: &Passed, runs: &[Run]) -> String {
    let mut out = String::from("## The servers and the runs\n\n");
    out += "| | Server | Date | KMIPKit | Languages | Where |\n|---|---|---|---|---|---|\n";
    for run in runs {
        out += &format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            letters(&run.server),
            called(root, &run.server),
            run.date,
            run.kmipkit,
            languages(&run.languages),
            run.from
        );
    }
    out += "\n## How many\n\n| Suite | Checks |";
    out += &NAMES.map(|name| format!(" {name} |")).concat();
    out += "\n|---|---:|";
    out += &"---:|".repeat(NAMES.len());
    let mut suites: Vec<&str> = Vec::new();
    for table in tables {
        if !suites.contains(&table.suite.as_str()) {
            suites.push(&table.suite);
        }
    }
    let of_suite = |suite: &str| -> Vec<&Row> {
        let of = |row: &&Row| {
            tables
                .iter()
                .any(|t| t.key == row.table && t.suite == suite)
        };
        rows.iter().filter(of).collect()
    };
    for suite in &suites {
        let rows = of_suite(suite);
        out += &format!("\n| `{suite}` | {} |", rows.len());
        for at in 0..NAMES.len() {
            let theirs = rows.iter().filter(|row| at == 0 || !only_rust(&row.table));
            let (mut all, mut green) = (0, 0);
            for row in theirs {
                all += 1;
                green += usize::from(!evidence(row, passed, at).is_empty());
            }
            out += &match (NOT_KEPT.contains(suite), all) {
                (true, _) | (_, 0) => " — |".to_owned(),
                _ => format!(" {green} |"),
            };
        }
    }
    out += "\n";
    for suite in &suites {
        out += &format!("\n## Suite `{suite}`\n");
        for table in tables.iter().filter(|table| table.suite == *suite) {
            let rows: Vec<&Row> = rows.iter().filter(|row| row.table == table.key).collect();
            out += &format!("\n### {}\n\n", table.title);
            let columns = if only_rust(&table.key) {
                1
            } else {
                NAMES.len()
            };
            let names = NAMES[..columns].join(" | ");
            out += &format!(
                "| Check | {names} | Last passed |\n|---|{}---|\n",
                ":-:|".repeat(columns)
            );
            for row in rows {
                out += &line(row, columns, passed);
            }
        }
    }
    out.trim_end().to_owned()
}

/// The servers a check passed against in a language, each with the last date.
fn evidence<'a>(row: &Row, passed: &'a Passed, language: usize) -> Vec<(&'a str, &'a str)> {
    let key = key(row);
    let of = |(server, checks): (&'a String, &'a BTreeMap<Check, Dates>)| {
        let date = checks.get(&key)?[language].as_str();
        (!date.is_empty()).then_some((server.as_str(), date))
    };
    passed.iter().filter_map(of).collect()
}

fn line(row: &Row, columns: usize, passed: &Passed) -> String {
    let name = format!("{}: {}", row.row, row.check)
        .replace('|', "\\|")
        .replace('<', "\\<");
    let mut marks = String::new();
    // Each server and date, with the languages of which it is the last.
    let mut said: BTreeMap<&str, BTreeMap<&str, Vec<usize>>> = BTreeMap::new();
    let mut green = BTreeSet::new();
    for language in 0..columns {
        let found = evidence(row, passed, language);
        marks += match found.is_empty() {
            _ if is_not_kept(&row.table) => " — |",
            true => " ❌ |",
            false => " ✅ |",
        };
        for (server, date) in found {
            said.entry(server)
                .or_default()
                .entry(date)
                .or_default()
                .push(language);
            green.insert(language);
        }
    }
    let said = said.iter().map(|(server, dates)| {
        let dates = dates
            .iter()
            .rev()
            .map(|(date, of)| match of.len() == green.len() {
                true => (*date).to_owned(),
                false => format!("{date} ({})", languages(of)),
            });
        format!(
            "{} {}",
            letters(server),
            dates.collect::<Vec<_>>().join(", ")
        )
    });
    let said = match is_not_kept(&row.table) {
        true => "not published".to_owned(),
        false => said.collect::<Vec<_>>().join("; "),
    };
    format!("| {name} |{marks} {said} |\n")
}

fn languages(of: &[usize]) -> String {
    of.iter()
        .map(|at| NAMES[*at])
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = "# X 1.0: KMIP interoperability results\n\n\
        > **Generated file.** Written by `kmipkit-verify-go` (`verifications/runners/go`), with KMIPKit 1.5.0, on 2026-12-28 10:48 UTC. Do not edit it.\n\n\
        ## 1. Operations\n\n- not here\n\n## 2. Every check\n\nOne line per check.\n\n### Operations\n\n\
        - **Activate**\n    - *a key*: pass. Sent: Create (Encrypt\\|Decrypt); Activate.\n        - noted: pass: no\n\
        - **Archive**\n    - *a key*. Sent: Archive.\n        - every configuration: server refuses Archive: no\n        - noted: pass: no\n\
        - **Get**\n    - *a key*. Sent: Get.\n        - KMIP 2.0, every transport: not in this version: no\n        - KMIP 2.1 over TTLV/TLS: pass only the flexible way; the standard way: no\n        - KMIP 2.1 over JSON/HTTPS: pass\n\n\
        ### A title of before\n\n- **Envelope: seal**\n    - *a key*: pass. Sent: Create.\n";

    fn table(key: &str, title: &str) -> Table {
        Table::named(key, title)
    }

    fn row(table: &str, row: &str, sent: &str) -> Row {
        Row {
            table: table.into(),
            row: row.into(),
            check: "a key".into(),
            sent: sent.into(),
        }
    }

    #[test]
    fn the_letters_of_a_release_candidate_are_of_its_version() {
        assert_eq!(letters("cosmian-kms-5.31.0"), "C5.31");
        assert_eq!(letters("keytend-kmip-server-0.10.0-rc.1"), "K0.10");
    }

    #[test]
    fn a_report_says_what_passed_and_when() {
        let report = Report::read(REPORT, &[table("operations", "Operations")]).unwrap();
        assert_eq!(
            (report.date.as_str(), report.kmipkit.as_str()),
            ("2026-12-28", "1.5.0")
        );
        assert_eq!(
            report.passed,
            [
                row(
                    "operations",
                    "Activate",
                    "Create (Encrypt|Decrypt); Activate"
                ),
                row("operations", "Get", "Get"),
                row("", "Envelope: seal", "Create"),
            ]
        );
        // Of another title, by its name; one that sends something else is another check.
        let today = [
            row(
                "operations",
                "Activate",
                "Create (Encrypt|Decrypt); Activate; Get",
            ),
            row("operations", "Get", "Get"),
            row("data-envelope", "Envelope: seal", "Create"),
        ];
        let found: Vec<Option<&Row>> = report
            .passed
            .iter()
            .map(|c| report.today(c, &today))
            .collect();
        assert_eq!(found, [None, Some(&today[1]), Some(&today[2])]);
        assert!(Report::read("# X\n", &[]).is_err());
    }

    #[test]
    fn a_line_has_its_marks_and_its_dates() {
        let check = row("operations", "Get", "Get");
        let dates = |all: [&str; 8]| BTreeMap::from([(key(&check), all.map(str::to_owned))]);
        let mut passed = Passed::new();
        assert_eq!(
            line(&check, 8, &passed),
            format!("| Get: a key |{}  |\n", " ❌ |".repeat(8))
        );
        passed.insert("cosmian-kms-5.31.0".into(), dates(["2026-12-28"; 8]));
        let (new, old) = ("2026-12-23", "2026-12-16");
        passed.insert(
            "pqctoday-kmip-0.17.0".into(),
            dates([new, old, old, "", old, new, old, ""]),
        );
        assert_eq!(
            line(&check, 8, &passed),
            format!(
                "| Get: a key |{} C5.31 2026-12-28; P0.17 2026-12-23 (Rust, Python), 2026-12-16 (C, Java, C++, Go) |\n",
                " ✅ |".repeat(8)
            )
        );
        // The same name, and another request: it has not passed.
        let stricter = row("operations", "Get", "Get; Get of another, which must fail");
        assert_eq!(
            line(&stricter, 8, &passed),
            format!("| Get: a key |{}  |\n", " ❌ |".repeat(8))
        );
        // What the suite of security finds is not said, nor is it a failure.
        let secret = row("security-tls", "TLS 1.0 is refused", "");
        assert_eq!(
            line(&secret, 1, &passed),
            "| TLS 1.0 is refused: a key | — | not published |\n"
        );
    }

    #[test]
    fn only_what_is_published_is_kept() {
        assert!(is_published("cosmian-kms-5.31.0").is_ok());
        for other in [
            "cosmian-kms-",
            "acme-kms-8.5.0",
            "kmip-server",
            "kmipkit-test-server",
        ] {
            assert!(is_published(other).is_err(), "{other}");
        }
    }
}
