//! Whether the tests and the OASIS test cases that
//! `docs/client-profiles.md` names exist. Part of `cargo xtask check`:
//!
//! - a link whose text is a name in code, to a `.rs` file, names a test of
//!   that file;
//! - a name in code with `-M-` or `-O-`, or that starts with `TC-`, is a case
//!   of `tests/vectors/oasis`: `BL-M-1-21` that one, `BL-M-1` the one of each
//!   version, `BL-M-*` at least one in each version.

use std::fs;
use std::path::Path;

/// The page.
const DOC: &str = "docs/client-profiles.md";

/// What each version puts at the end of the names of its cases.
const VERSIONS: [&str; 3] = ["-20", "-21", "-30"];

/// The names of the page that are of nothing, one line each.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let page = fs::read_to_string(root.join(DOC)).map_err(|e| format!("{DOC}: {e}"))?;
    let mut cases = Vec::new();
    names_of_files(&root.join("tests/vectors/oasis"), &mut cases)
        .map_err(|e| format!("tests/vectors/oasis: {e}"))?;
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

fn names_of_files(folder: &Path, names: &mut Vec<String>) -> std::io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            names_of_files(&path, names)?;
        } else if let Some(name) = path.file_stem().and_then(|name| name.to_str()) {
            names.push(name.to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check;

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
