//! Whether the tests and the OASIS test cases that
//! `docs/client-profiles.md` names exist. Part of `cargo xtask check`:
//!
//! - a link whose text is a name in code, to a `.rs` file, names a test of
//!   that file;
//! - a name in code with `-M-` or `-O-`, or that starts with `TC-`, is a case
//!   of `tests/vectors/oasis`: `BL-M-1-21` that one, `BL-M-1` the one of each
//!   version, `BL-M-*` at least one in each version.
//!
//! `cargo xtask client-profiles [--check]` writes the table of the README from
//! the one of that page (*What is claimed*), with how many of the mandatory
//! cases of each profile pass. `cargo xtask check` looks that it is so.

use std::fs;
use std::path::Path;

/// The page.
const DOC: &str = "docs/client-profiles.md";

/// The test cases of OASIS.
const CASES: &str = "tests/vectors/oasis";

/// What each version puts at the end of the names of its cases.
const VERSIONS: [&str; 3] = ["-20", "-21", "-30"];

/// The table of the README, between its marks.
const README: &str = "README.md";
const BEGIN: &str = "<!-- The table below is written by `cargo xtask client-profiles`. -->";
const END: &str = "<!-- End of the table of the client profiles. -->";
/// The columns of the table of the page.
const HEADER: &str = "| Client profile | KMIP 2.0 | KMIP 2.1 | KMIP 3.0 | Mandatory test cases that pass | Shown by |";

/// What is said when the README has another table.
const STALE: &str = "README.md: its table of the client profiles is not the one of \
                     docs/client-profiles.md. Run `cargo xtask client-profiles`.";

/// Writes the table of the README, or fails if it is not that of the page.
pub fn run(root: &Path, check: bool) -> Result<(), String> {
    let (readme, wanted) = readme(root)?;
    if readme != wanted {
        if check {
            return Err(STALE.into());
        }
        fs::write(root.join(README), wanted).map_err(|e| format!("{README}: {e}"))?;
    }
    println!("client-profiles: the table of {README} is that of {DOC}");
    Ok(())
}

/// The README as it is, and as the page makes it.
fn readme(root: &Path) -> Result<(String, String), String> {
    let read = |file: &str| fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"));
    let table = table(&read(DOC)?, &mandatory(root)?).map_err(|e| format!("{DOC}: {e}"))?;
    let readme = read(README)?;
    let wanted = crate::server_pages::replace_between(&readme, BEGIN, END, &table)
        .map_err(|e| format!("{README}: {e}"))?;
    Ok((readme, wanted))
}

/// The table of the README: that of the page, with the cases counted in place
/// of a `yes`, keeping the version columns compact so the table fits without
/// horizontal scrolling.
fn table(page: &str, cases: &[String]) -> Result<String, String> {
    let mut lines = page.lines().skip_while(|line| *line != HEADER);
    lines.next().ok_or_else(|| format!("no table `{HEADER}`"))?;
    let mut out =
        String::from("| Client profile | KMIP 2.0 | KMIP 2.1 | KMIP 3.0 |\n|---|---|---|---|");
    let rows = lines.skip(1).take_while(|line| line.starts_with('|'));
    let fix_links = |s: &str| s.replace("](#", "](docs/client-profiles.md#");
    for row in rows.map(crate::server_pages::cells) {
        let [name, claims @ .., pass, _] = row.as_slice() else {
            return Err(format!("a row without its columns: {row:?}"));
        };
        let patterns: Vec<&str> = pass.split('`').skip(1).step_by(2).collect();
        let same_claim = claims.windows(2).all(|pair| pair[0] == pair[1]);
        let shared_note = if same_claim {
            claims.first().and_then(|claim| {
                if let Some(condition) = claim.strip_prefix("yes") {
                    let note = condition.trim().trim_start_matches(',').trim();
                    (!note.is_empty()).then(|| fix_links(note))
                } else if claim.starts_with("[in part](") {
                    Some(fix_links(claim))
                } else {
                    None
                }
            })
        } else {
            None
        };
        match &shared_note {
            Some(note) => out += &format!("\n| {name} ({note}) |"),
            None => out += &format!("\n| {name} |"),
        }
        for (claim, version) in claims.iter().zip(VERSIONS) {
            let all = cases.iter().filter(|case| {
                patterns
                    .iter()
                    .any(|pattern| match pattern.strip_suffix('*') {
                        Some(start) => case.starts_with(start) && case.ends_with(version),
                        None => **case == format!("{pattern}{version}"),
                    })
            });
            let all = all.count();
            if all == 0 {
                return Err(format!("{name}: no mandatory case of {version}"));
            }
            let passed = if pass.starts_with("none of ") { 0 } else { all };
            let count = format!("{passed}/{all}");
            let cell = match claim.strip_prefix("yes") {
                Some(_) if passed == all && shared_note.is_some() => count,
                Some(condition) if passed == all => format!("{count}{condition}"),
                None if claim.starts_with("[in part](") && shared_note.is_some() => count,
                None if claim.starts_with("[in part](") => format!("in part, {count}"),
                _ => return Err(format!("{name}: `{claim}` with {count} cases")),
            };
            // A link of the page to itself is one to the page.
            out += &format!(" {} |", fix_links(&cell));
        }
    }
    Ok(out)
}

/// The names of the mandatory cases of the profiles, of every version.
fn mandatory(root: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    names_of_files(
        &root.join(CASES),
        &|path| {
            path.parent()
                .is_some_and(|folder| folder.ends_with("mandatory"))
        },
        &mut names,
    )
    .map_err(|e| format!("{CASES}: {e}"))?;
    Ok(names)
}

/// The names of the page that are of nothing, and whether the README has its
/// table, one line each.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let mut found = names_of_nothing(root)?;
    let (readme, wanted) = readme(root)?;
    if readme != wanted {
        found.push(STALE.into());
    }
    Ok(found)
}

fn names_of_nothing(root: &Path) -> Result<Vec<String>, String> {
    let page = fs::read_to_string(root.join(DOC)).map_err(|e| format!("{DOC}: {e}"))?;
    let mut cases = Vec::new();
    names_of_files(&root.join(CASES), &|_| true, &mut cases)
        .map_err(|e| format!("{CASES}: {e}"))?;
    let source = |link: &str| fs::read_to_string(root.join("docs").join(link)).ok();
    let (names, found) = check(&page, &cases, source);
    if names.contains(&0) {
        return Err(format!("{DOC}: no test or no test case is found in it"));
    }
    Ok(found.into_iter().map(|p| format!("{DOC}: {p}")).collect())
}

/// How many tests and cases `page` names, and those that do not exist.
fn check(
    page: &str,
    cases: &[String],
    source: impl Fn(&str) -> Option<String>,
) -> ([usize; 2], Vec<String>) {
    let (mut named, mut found) = ([0, 0], Vec::new());
    // Between backticks: every second piece.
    let pieces: Vec<&str> = page.split('`').collect();
    for (index, &name) in pieces.iter().enumerate().skip(1).step_by(2) {
        let link = pieces
            .get(index + 1)
            .and_then(|after| after.strip_prefix("](")?.split_once(')'))
            .map(|(link, _)| link)
            .filter(|link| link.ends_with(".rs"));
        if let Some(link) = link {
            named[0] += 1;
            if !source(link).is_some_and(|source| has_test(&source, name)) {
                found.push(format!("{link} has no test {name}"));
            }
        } else if name.contains("-M-") || name.contains("-O-") || name.starts_with("TC-") {
            named[1] += 1;
            let of_one = VERSIONS.iter().any(|version| name.ends_with(version));
            let endings: &[&str] = if of_one { &[""] } else { &VERSIONS };
            for ending in endings {
                let exists = match name.strip_suffix('*') {
                    Some(start) => cases
                        .iter()
                        .any(|case| case.starts_with(start) && case.ends_with(ending)),
                    None => cases.contains(&format!("{name}{ending}")),
                };
                if !exists {
                    found.push(format!("there is no OASIS test case {name}{ending}"));
                }
            }
        }
    }
    (named, found)
}

/// Whether `source` has a function `name` with an attribute of a test.
fn has_test(source: &str, name: &str) -> bool {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    lines.iter().enumerate().any(|(index, line)| {
        let line = line.strip_prefix("async ").unwrap_or(line);
        line.strip_prefix("fn ")
            .and_then(|rest| rest.strip_prefix(name))
            .is_some_and(|rest| rest.starts_with('('))
            && lines[..index]
                .iter()
                .rev()
                .take_while(|above| above.starts_with("#["))
                .any(|above| above.starts_with("#[test]") || above.starts_with("#[tokio::test"))
    })
}

fn names_of_files(
    folder: &Path,
    wanted: &dyn Fn(&Path) -> bool,
    names: &mut Vec<String>,
) -> std::io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            names_of_files(&path, wanted, names)?;
        } else if wanted(&path)
            && let Some(name) = path.file_stem().and_then(|name| name.to_str())
        {
            names.push(name.to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{HEADER, check, table};

    #[test]
    fn the_readme_counts_the_cases_of_the_page() {
        let cases = [
            "BL-M-1-20",
            "BL-M-2-20",
            "BL-M-1-21",
            "BL-M-1-30",
            "BL-M-10-30",
        ]
        .map(String::from);
        let page =
            |row: &str| format!("# P\n\n{HEADER}\n|---|---|---|---|---|---|\n{row}\n\nMore.\n");
        let good =
            page("| Baseline Client | yes | yes | yes, [with X](#x) | `BL-M-*` | [`b`](b.rs) |");
        assert!(table(&good, &cases).unwrap().ends_with(
            "\n| Baseline Client | 2/2 | 1/1 | 2/2, [with X](docs/client-profiles.md#x) |"
        ));
        let part =
            page("| Tape | [in part](#w) | [in part](#w) | [in part](#w) | none of `BL-M-1` | |");
        assert!(
            table(&part, &cases)
                .unwrap()
                .ends_with("\n| Tape ([in part](docs/client-profiles.md#w)) | 0/1 | 0/1 | 0/1 |")
        );
        // A claim with no case that passes, or of cases that do not exist.
        for row in [
            "| T | yes | yes | yes | none of `BL-M-1` | |",
            "| T | yes | yes | yes | `TL-M-*` | |",
        ] {
            assert!(table(&page(row), &cases).is_err());
        }
        assert!(table("# P\n", &cases).is_err());
    }

    #[test]
    fn a_name_of_nothing_is_found() {
        let cases = ["BL-M-1-20", "BL-M-1-21", "BL-M-1-30", "BL-M-2-30"].map(String::from);
        let source = |link: &str| {
            (link == "../a.rs").then(|| {
                "#[test]\n#[ignore]\nfn there() {}\n\nfn helper() {}\n#[tokio::test]\nasync fn waits() {}"
                    .to_string()
            })
        };
        let problems = |page: &str| check(page, &cases, source).1;
        let good = "[`there`](../a.rs), [`waits`](../a.rs), `BL-M-1`, `BL-M-1-21`, `BL-M-*`, \
                    `AES256-SHA256`, [`x`](x.md)";
        assert_eq!(check(good, &cases, source), ([2, 3], Vec::new()));
        for bad in ["ther", "helper", "gone"] {
            let page = format!("[`{bad}`](../a.rs)");
            assert_eq!(problems(&page), [format!("../a.rs has no test {bad}")]);
        }
        assert_eq!(problems("[`there`](../b.rs)").len(), 1);
        // KMIP 2.0 and 2.1 have no second case.
        assert_eq!(problems("`BL-M-2`").len(), 2);
        assert_eq!(problems("`BL-M-3-30` and `TC-X-*`").len(), 4);
    }
}
