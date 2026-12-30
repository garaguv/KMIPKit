//! `cargo xtask server-pages [--check] [--report FILE]...`: the page of each
//! tested server (`docs/interop/<server>.md`).
//!
//! A page is one file. Written by hand: what the server is, how it was run,
//! what it says about the library, and the analysis of every difference
//! found, each a heading `### D1. Title` followed by a line
//! `*Whose:* the server. *Rows:* 1 Add Attribute; 16 Rotate Offset.` that
//! names the rows of the tables it explains (the number of the table, then
//! the row as the table writes it). Copied from the report of the last run,
//! between marks: the summary and the tables, and the list of every check.
//!
//! The tables get one more column, *Comment*, filled here: for a row that
//! differences explain, whose each is and a link to it; for any other row
//! that does not pass, "refused by the server" when the server only refused
//! (it does not offer it), with a link to its checks. A row with a wrong
//! result, a library error or a transport error that no difference explains
//! is "not analysed", and `--check` fails on it: every such row is analysed.
//!
//! `--report FILE` takes the tables and the checks from a report that
//! `kmipkit-verify` wrote (`<server>-results.md`), for the page
//! `<server>.md`; without it, from the page itself, so that a change of the
//! analysis is carried into the tables.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const BEGIN: &str =
    "<!-- The tables below are copied from the report by `cargo xtask server-pages`. -->";
const END: &str = "<!-- End of the tables of the report. -->";
const CHECKS_BEGIN: &str =
    "<!-- The list below is copied from the report by `cargo xtask server-pages`. -->";
const CHECKS_END: &str = "<!-- End of the list of the report. -->";
const RESULTS: &str = "-results.md";
const COMMENT: &str = "Comment";
const EVERY_CHECK: &str = "## Every check";

/// The summary and the tables of a report: from `## Summary` to the first
/// heading after the tables (the lists of checks).
fn report_tables(report: &str) -> Result<String, String> {
    let start = report
        .find("\n## Summary\n")
        .ok_or("the report has no `## Summary`")?;
    let rest = &report[start + 1..];
    let end = numbered_headings(rest)
        .into_iter()
        .find(|(_, title)| {
            title.starts_with("Rows where")
                || title.starts_with("Other checks")
                || title.starts_with("Every check")
        })
        .map(|(at, _)| at)
        .ok_or("the report has no list of checks after its tables")?;
    let tables = rest[..end].trim_end();
    // The summary names the warning about the settings of the server, which the
    // report has at its beginning.
    let warning: Vec<&str> = report[..start]
        .lines()
        .skip_while(|line| *line != "> [!WARNING]")
        .take_while(|line| line.starts_with('>'))
        .collect();
    if warning.is_empty() {
        return Ok(tables.to_owned());
    }
    let tables = tables.trim_start_matches("## Summary\n");
    Ok(format!("## Summary\n\n{}\n{tables}", warning.join("\n")))
}

/// The list of every check of a report, under the heading `## Every check`.
fn report_checks(report: &str) -> Result<String, String> {
    let (at, _) = numbered_headings(report)
        .into_iter()
        .find(|(_, title)| title.starts_with("Every check"))
        .ok_or("the report has no `Every check`")?;
    let rest = &report[at..];
    let body = rest.split_once('\n').map_or("", |(_, body)| body);
    Ok(format!("{EVERY_CHECK}\n{}", body.trim_end()))
}

/// The headings `## N. Title` of a text: where each starts, and its title.
pub(crate) fn numbered_headings(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if let Some(rest) = line.strip_prefix("## ")
            && let Some((number, title)) = rest.split_once(". ")
            && !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
        {
            found.push((at, title.trim().to_owned()));
        }
        at += line.len();
    }
    found
}

/// The text between two marks of a page.
fn between<'a>(page: &'a str, begin: &str, end: &str) -> Result<&'a str, String> {
    let start = page
        .find(begin)
        .ok_or_else(|| format!("the page has no line `{begin}`"))?;
    let stop = page[start..]
        .find(end)
        .map(|stop| start + stop)
        .ok_or_else(|| format!("the page has no line `{end}` after `{begin}`"))?;
    Ok(page[start + begin.len()..stop].trim())
}

/// The page with `text` between two marks.
pub(crate) fn replace_between(
    page: &str,
    begin: &str,
    end: &str,
    text: &str,
) -> Result<String, String> {
    let start = page
        .find(begin)
        .ok_or_else(|| format!("the page has no line `{begin}`"))?;
    let stop = page[start..]
        .find(end)
        .map(|stop| start + stop)
        .ok_or_else(|| format!("the page has no line `{end}` after `{begin}`"))?;
    Ok(format!(
        "{}{begin}\n\n{text}\n\n{}",
        &page[..start],
        &page[stop..]
    ))
}

/// The cells of a line of a table.
pub(crate) fn cells(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    inner
        .split('|')
        .map(|cell| cell.trim().to_owned())
        .collect()
}

fn row_line(cells: &[String]) -> String {
    format!("| {} |", cells.join(" | "))
}

/// An anchor as GitHub and mdBook make it of a heading: lower case, letters,
/// digits, `-` and `_`, spaces made `-`, the rest left out.
fn slug(text: &str) -> String {
    let mut slug = String::new();
    for c in text.trim().chars() {
        if c.is_alphanumeric() || c == '-' || c == '_' {
            slug.extend(c.to_lowercase());
        } else if c.is_whitespace() {
            slug.push('-');
        }
    }
    slug
}

/// The anchor of a row in the list of every check.
fn check_anchor(table: u32, row: &str) -> String {
    format!("check-{table}-{}", slug(row))
}

/// A difference of the analysis.
#[derive(Debug, Clone, PartialEq)]
struct Difference {
    id: String,
    title: String,
    anchor: String,
    whose: String,
    rows: Vec<(u32, String)>,
}

/// The differences written in a page: headings `D1. Title` (any level from
/// `##` to `####`, outside what is copied from the report) with their
/// `*Whose:*` and `*Rows:*`.
fn differences(page: &str) -> Result<Vec<Difference>, String> {
    let mut hand = page.to_owned();
    for (begin, end) in [(BEGIN, END), (CHECKS_BEGIN, CHECKS_END)] {
        if let (Some(start), Some(stop)) = (hand.find(begin), hand.find(end)) {
            hand.replace_range(start..stop, "");
        }
    }
    let mut found: Vec<Difference> = Vec::new();
    for line in hand.lines() {
        let heading = line.trim_start_matches('#');
        if line.starts_with('#') && (2..=4).contains(&(line.len() - heading.len())) {
            let heading = heading.trim();
            if let Some((id, title)) = heading.split_once(". ")
                && id.len() >= 2
                && id.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && id.chars().skip(1).all(|c| c.is_ascii_digit())
            {
                found.push(Difference {
                    id: id.to_owned(),
                    title: title.replace(['*', '`'], "").trim().to_owned(),
                    anchor: slug(heading),
                    whose: String::new(),
                    rows: Vec::new(),
                });
            }
            continue;
        }
        let Some(current) = found.last_mut() else {
            continue;
        };
        if let Some(rest) = line.trim().strip_prefix("*Whose:*") {
            let (whose, rows) = match rest.split_once("*Rows:*") {
                Some((whose, rows)) => (whose, Some(rows)),
                None => (rest, None),
            };
            current.whose = whose.trim().trim_end_matches('.').trim().to_owned();
            for row in rows.unwrap_or("").trim().trim_end_matches('.').split(';') {
                let row = row.trim();
                if row.is_empty() {
                    continue;
                }
                let (number, name) = row.split_once(' ').ok_or_else(|| {
                    format!("{}: the row `{row}` has no table number", current.id)
                })?;
                let number: u32 = number.parse().map_err(|_| {
                    format!("{}: `{number}` is not the number of a table", current.id)
                })?;
                current.rows.push((number, name.trim().to_owned()));
            }
        }
    }
    Ok(found)
}

/// How a row of a table did.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Measured {
    Good,
    Flexible,
    Bad,
}

/// What failed in the checks of each row: (table title, row) to the
/// outcomes of the checks that did not pass.
fn failures(checks: &str) -> BTreeMap<(String, String), BTreeSet<&'static str>> {
    const OUTCOMES: [&str; 6] = [
        "pass only the flexible way",
        "server refuses",
        "wrong result",
        "library error",
        "transport error",
        "not in this version",
    ];
    let mut found: BTreeMap<(String, String), BTreeSet<&'static str>> = BTreeMap::new();
    let mut table = String::new();
    let mut row = String::new();
    for line in checks.lines() {
        if let Some(title) = line.strip_prefix("### ") {
            table = title.trim().to_owned();
        } else if let Some(rest) = line.strip_prefix("- ") {
            let rest = rest
                .trim_start_matches(|c| c != '*')
                .trim_start_matches("**");
            row = rest.split("**").next().unwrap_or("").to_owned();
            found.entry((table.clone(), row.clone())).or_default();
        } else if let Some(rest) = line.strip_prefix("        - ") {
            if rest.starts_with("noted:") {
                continue;
            }
            let Some((_, outcome)) = rest.split_once(": ") else {
                continue;
            };
            if let Some(outcome) = OUTCOMES.iter().find(|o| outcome.starts_with(**o)) {
                found
                    .entry((table.clone(), row.clone()))
                    .or_default()
                    .insert(outcome);
            }
        }
    }
    found
}

/// The comment of a row.
fn comment(
    table: u32,
    title: &str,
    row: &str,
    measured: Measured,
    explained: &[&Difference],
    failed: Option<&BTreeSet<&'static str>>,
    unexplained: &mut Vec<String>,
) -> String {
    let link = format!("[checks](#{})", check_anchor(table, row));
    let mut parts: Vec<String> = explained
        .iter()
        .map(|d| {
            let whose = if d.whose.is_empty() { "?" } else { &d.whose };
            let mut whose = whose.to_owned();
            if let Some(first) = whose.get(..1) {
                whose.replace_range(..1, &first.to_uppercase());
            }
            format!("{whose}: [{}](#{}) {}", d.id, d.anchor, d.title)
        })
        .collect();
    if !parts.is_empty() {
        return parts.join("; ");
    }
    if measured == Measured::Good {
        return String::new();
    }
    let failed = failed.cloned().unwrap_or_default();
    let refused_only = failed.iter().all(|o| {
        matches!(
            *o,
            "server refuses" | "not in this version" | "pass only the flexible way"
        )
    });
    if measured == Measured::Flexible {
        parts.push(format!("Passes with the server's profile ({link})"));
    } else if refused_only && failed.contains("server refuses") {
        parts.push(format!("Refused by the server ({link})"));
    } else {
        unexplained.push(format!("{table}. {title}: {row}"));
        parts.push(format!("Not analysed ({link})"));
    }
    parts.join("; ")
}

/// The tables without the column *Comment*, as the report has them.
fn without_comments(tables: &str) -> String {
    let mut out = Vec::new();
    let mut drop = false;
    for line in tables.lines() {
        if !line.starts_with('|') {
            drop = false;
            out.push(line.to_owned());
            continue;
        }
        let mut row = cells(line);
        if row.last().map(String::as_str) == Some(COMMENT) {
            drop = true;
        }
        if drop {
            row.pop();
            out.push(row_line(&row));
        } else {
            out.push(line.to_owned());
        }
    }
    out.join("\n")
}

/// The tables with the column *Comment*.
fn with_comments(
    tables: &str,
    differences: &[Difference],
    checks: &str,
    unexplained: &mut Vec<String>,
) -> Result<String, String> {
    let failed = failures(checks);
    let mut used: BTreeSet<(u32, String)> = BTreeSet::new();
    let mut out = Vec::new();
    let mut table: Option<(u32, String)> = None;
    let mut measured_columns: Vec<usize> = Vec::new();
    let mut header = true;
    for line in tables.lines() {
        if let Some(rest) = line.strip_prefix("## ")
            && let Some((number, title)) = rest.split_once(". ")
            && let Ok(number) = number.parse::<u32>()
        {
            table = Some((number, title.trim().to_owned()));
        }
        if !line.starts_with('|') {
            header = true;
            out.push(line.to_owned());
            continue;
        }
        let mut row = cells(line);
        let Some((number, title)) = &table else {
            out.push(line.to_owned());
            continue;
        };
        if header {
            measured_columns = row
                .iter()
                .enumerate()
                .filter(|(_, cell)| cell.starts_with("Measured"))
                .map(|(i, _)| i)
                .collect();
            header = false;
            if measured_columns.is_empty() {
                out.push(line.to_owned());
                continue;
            }
            row.push(COMMENT.into());
            out.push(row_line(&row));
            continue;
        }
        if measured_columns.is_empty() {
            out.push(line.to_owned());
            continue;
        }
        if row
            .iter()
            .all(|cell| cell.chars().all(|c| matches!(c, '-' | ':')))
        {
            row.push("---".into());
            out.push(row_line(&row));
            continue;
        }
        let name = row[0].clone();
        let states: Vec<&str> = measured_columns
            .iter()
            .filter_map(|&i| row.get(i).map(String::as_str))
            .collect();
        let measured = if states
            .iter()
            .any(|s| s.starts_with('❌') || s.starts_with('⚠'))
        {
            Measured::Bad
        } else if states.iter().any(|s| s.starts_with('🔧')) {
            Measured::Flexible
        } else {
            Measured::Good
        };
        let explained: Vec<&Difference> = differences
            .iter()
            .filter(|d| d.rows.iter().any(|(n, r)| n == number && *r == name))
            .collect();
        if !explained.is_empty() {
            used.insert((*number, name.clone()));
        }
        row.push(comment(
            *number,
            title,
            &name,
            measured,
            &explained,
            failed.get(&(title.clone(), name.clone())),
            unexplained,
        ));
        out.push(row_line(&row));
    }
    for d in differences {
        for (n, r) in &d.rows {
            if !used.contains(&(*n, r.clone())) {
                return Err(format!(
                    "{} names the row `{n} {r}`, which no table has",
                    d.id
                ));
            }
        }
    }
    Ok(out.join("\n"))
}

/// The list of every check, with an anchor on each row.
fn with_anchors(checks: &str, tables: &str) -> String {
    let numbers: BTreeMap<String, u32> = numbered_headings(tables)
        .into_iter()
        .filter_map(|(at, title)| {
            let number = tables[at + 3..].split_once('.')?.0.parse().ok()?;
            Some((title, number))
        })
        .collect();
    let mut table = None;
    let mut out = Vec::new();
    for line in checks.lines() {
        if let Some(title) = line.strip_prefix("### ") {
            table = numbers.get(title.trim()).copied();
        }
        let bare = strip_anchor(line);
        match (table, bare.strip_prefix("- **")) {
            (Some(number), Some(rest)) => {
                let row = rest.split("**").next().unwrap_or("");
                out.push(format!(
                    "- <a id=\"{}\"></a>**{rest}",
                    check_anchor(number, row)
                ));
            }
            _ => out.push(bare),
        }
    }
    out.join("\n")
}

fn strip_anchor(line: &str) -> String {
    if let Some(rest) = line.strip_prefix("- <a id=\"")
        && let Some((_, after)) = rest.split_once("\"></a>")
    {
        return format!("- {after}");
    }
    line.to_owned()
}

/// The page as it must be: its tables and checks (from `report` if given,
/// otherwise its own), with the comments of its differences.
fn page_as_it_must_be(
    page: &str,
    report: Option<&str>,
    unexplained: &mut Vec<String>,
) -> Result<String, String> {
    let (tables, checks) = match report {
        Some(report) => (report_tables(report)?, report_checks(report)?),
        None => (
            without_comments(between(page, BEGIN, END)?),
            between(page, CHECKS_BEGIN, CHECKS_END)?
                .lines()
                .map(strip_anchor)
                .collect::<Vec<_>>()
                .join("\n"),
        ),
    };
    let differences = differences(page)?;
    let tables = with_comments(&tables, &differences, &checks, unexplained)?;
    let checks = with_anchors(&checks, &tables);
    let page = replace_between(page, BEGIN, END, &tables)?;
    replace_between(&page, CHECKS_BEGIN, CHECKS_END, &checks)
}

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let check = args.iter().any(|a| a == "--check");
    let mut reports: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--check" => {}
            "--report" => {
                let file = PathBuf::from(rest.next().ok_or("--report needs a file")?);
                let name = file
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_suffix(RESULTS))
                    .ok_or_else(|| {
                        format!("{}: a report is named <server>{RESULTS}", file.display())
                    })?
                    .to_owned();
                reports.insert(name, file);
            }
            other => return Err(format!("server-pages: unknown option {other}")),
        }
    }
    if check && !reports.is_empty() {
        return Err("server-pages: --check takes no --report".into());
    }
    let dir = root.join("docs/interop");
    let mut names: Vec<String> = fs::read_dir(&dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".md") && name != "README.md")
        .map(|name| name.trim_end_matches(".md").to_owned())
        .collect();
    names.sort();
    for name in reports.keys() {
        if !names.contains(name) {
            return Err(format!(
                "docs/interop/{name}.md: the page of that report does not exist"
            ));
        }
    }
    let read = |path: &Path| {
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
    };
    let mut stale = Vec::new();
    let mut unexplained = Vec::new();
    for name in &names {
        let path = dir.join(format!("{name}.md"));
        let page = read(&path)?;
        let report = reports.get(name).map(|file| read(file)).transpose()?;
        let mut here = Vec::new();
        let wanted = page_as_it_must_be(&page, report.as_deref(), &mut here)
            .map_err(|e| format!("docs/interop/{name}.md: {e}"))?;
        unexplained.extend(here.into_iter().map(|row| format!("{name}: {row}")));
        if wanted == page {
            continue;
        }
        if check {
            stale.push(format!("docs/interop/{name}.md"));
        } else {
            fs::write(&path, wanted)
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            println!("wrote docs/interop/{name}.md");
        }
    }
    if !stale.is_empty() {
        return Err(format!(
            "these pages are not as their tables, checks and differences make them: {}. Run `cargo xtask server-pages`.",
            stale.join(", ")
        ));
    }
    if !unexplained.is_empty() {
        let list = unexplained.join("\n  ");
        let message = format!(
            "rows with a wrong result, a library error or a transport error that no difference explains (a `*Rows:*` line):\n  {list}"
        );
        if check {
            return Err(message);
        }
        eprintln!("server-pages: {message}");
    }
    println!("server-pages: {} pages are as they must be", names.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = "# X\n\nintro\n\n## Summary\n\n| a |\n\n## 1. Operations\n\n\
        | Operation | Measured 3.0 | Passed 3.0 | |\n|---|:---:|:---:|:---:|\n\
        | Activate | ✅ | 1/1 |  |\n| Archive | ❌ | 0/1 |  |\n| Check | ❌ | 0/1 |  |\n\
        | Add Attribute | ⚠️ | 1/2 |  |\n\n\
        ## 18. Other checks\n\n- one\n\n## 19. Every check\n\nOne line per check.\n\n\
        ### Operations\n\n- **Activate**\n    - *a key*: pass.\n\
        - **Archive**\n    - *a key*. Sent: Archive.\n        - every configuration: server refuses Archive: no\n\
        - **Check**\n    - *a key*. Sent: Check.\n        - every configuration: wrong result: no\n\
        - **Add Attribute**\n    - *a key*. Sent: Add.\n        - every configuration: wrong result: no\n";

    fn page(analysis: &str) -> String {
        format!(
            "# S\n\nby hand\n\n{BEGIN}\n\nold\n\n{END}\n\n## Differences\n\n{analysis}\n\n{CHECKS_BEGIN}\n\nold\n\n{CHECKS_END}\n"
        )
    }

    #[test]
    fn the_tables_end_where_the_checks_start() {
        assert!(
            report_tables(REPORT)
                .unwrap()
                .ends_with("| Add Attribute | ⚠️ | 1/2 |  |")
        );
        assert!(
            report_checks(REPORT)
                .unwrap()
                .starts_with("## Every check\n")
        );
        assert!(report_tables("# X\n\nnothing\n").is_err());
        // The warning that the summary names comes with it.
        let warned = REPORT.replace("intro\n", "> [!WARNING]\n> Its settings.\n\nintro\n");
        assert!(
            report_tables(&warned)
                .unwrap()
                .starts_with("## Summary\n\n> [!WARNING]\n> Its settings.\n\n| a |")
        );
    }

    #[test]
    fn rows_get_whose_and_a_link() {
        let analysis =
            "### P1. *Add* is wrong\n\n*Whose:* the server. *Rows:* 1 Add Attribute.\n\nWhy.";
        let mut unexplained = Vec::new();
        let made = page_as_it_must_be(&page(analysis), Some(REPORT), &mut unexplained).unwrap();
        assert!(made.contains("| Operation | Measured 3.0 | Passed 3.0 |  | Comment |"));
        assert!(made.contains("| Activate | ✅ | 1/1 |  |  |"));
        assert!(made.contains(
            "| Archive | ❌ | 0/1 |  | Refused by the server ([checks](#check-1-archive)) |"
        ));
        assert!(made.contains(
            "| Add Attribute | ⚠️ | 1/2 |  | The server: [P1](#p1-add-is-wrong) Add is wrong |"
        ));
        assert!(made.contains("- <a id=\"check-1-archive\"></a>**Archive**"));
        assert_eq!(unexplained, ["1. Operations: Check"]);
        // Made again from itself, it is the same.
        let mut again = Vec::new();
        assert_eq!(page_as_it_must_be(&made, None, &mut again).unwrap(), made);
    }

    #[test]
    fn a_row_no_table_has_is_an_error() {
        let analysis = "### P1. Wrong\n\n*Whose:* the server. *Rows:* 1 Nothing.";
        assert!(page_as_it_must_be(&page(analysis), Some(REPORT), &mut Vec::new()).is_err());
    }
}
