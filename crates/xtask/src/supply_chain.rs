//! Whether `docs/evaluating/supply-chain.md` still says what `Cargo.lock`
//! says. Part of `cargo xtask check`:
//!
//! - each `cargo tree ...` command of the page that is followed by a
//!   ```` ```text ```` block is run, and its output must be that block (the
//!   path cargo prints after a package of the workspace left out);
//! - each `<crate> v<version>` of the page, and each `` `<crate>` (<version>
//!   in `Cargo.lock`) ``, must be a package of `Cargo.lock` at that version
//!   (or, for the second, the build metadata of it: `openssl-src`'s
//!   `400.0.3+4.0.4` carries OpenSSL 4.0.4);
//! - the sentence that counts the packages of `Cargo.lock` must count them;
//! - each page of `DIRECT` must count and name the crates that the library
//!   depends on without a feature.
//!
//! And the `Cargo.lock` of what runs in Kubernetes, a project of its own, has
//! the `kmipkit` and the `openssl-src` of this one: its image says so.
//!
//! The other numbers of the page are prose that a person writes from the
//! trees; the trees and versions they are written from are what is checked.
//!
//! `cargo xtask openssl`, apart because it reads the network, is whether that
//! OpenSSL is one that OpenSSL supports
//! (`docs/decisions/0087-the-openssl-inside-has-support.md`).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::published::download;

/// The page.
pub const DOC: &str = "docs/evaluating/supply-chain.md";

/// The manifest of the library.
const MANIFEST: &str = "crates/kmipkit/Cargo.toml";

/// Where the pages count those crates: the page, the words of it (`{}` is the
/// count in words, `{n}` in digits) and, if it names them after those words,
/// what the names end at.
const DIRECT: [(&str, &str, Option<&str>); 5] = [
    (
        "crates/kmipkit/README.md",
        "By default it depends on {} crates: ",
        Some(". "),
    ),
    ("docs/rust.md", "{} crates and what they need: ", Some(". ")),
    ("CONTRIBUTING.md", "The library has {} (", None),
    (DOC, " on Linux: {n} chosen, ", None),
    (DOC, "### The {} that were chosen ", Some(" ### ")),
];

/// The other `Cargo.lock` whose OpenSSL is released.
const NESTED: &str = "crates/kmipkit-kubernetes/Cargo.lock";

/// OpenSSL's page of its releases: the newest of each line with support, and no
/// other.
const RELEASES: &str = "https://openssl-library.org/source/";

/// A package of `Cargo.lock`.
#[derive(Debug, PartialEq)]
struct Locked {
    name: String,
    version: String,
    /// From a registry or git; `false` for a package of the workspace.
    sourced: bool,
}

/// What the page says that `Cargo.lock` does not; empty if they agree.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let read = |file: &str| fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"));
    let page = read(DOC)?;
    let locked = lock(&read("Cargo.lock")?)?;
    let mut found = mentions(&page, &locked);
    for (command, block) in trees(&page) {
        let output = run(root, &command)?;
        if output.trim_end() != block.trim_end() {
            found.push(format!(
                "the output of `{command}` is not the block that follows it; it is now:\n{output}"
            ));
        }
    }
    let mut found: Vec<String> = found.into_iter().map(|p| format!("{DOC}: {p}")).collect();
    let manifest = read(MANIFEST)?;
    let direct = direct(&manifest);
    for (file, words, names_end) in DIRECT {
        let wrong = counts(&read(file)?, words, names_end, &direct);
        found.extend(wrong.map(|problem| format!("{file}: {problem}")));
    }
    found.extend(apart(&locked, &lock(&read(NESTED)?)?));
    Ok(found)
}

/// The crates a manifest depends on, those of some systems alone among them, but
/// the optional ones.
fn direct(manifest: &str) -> Vec<&str> {
    let mut inside = false;
    manifest
        .lines()
        .filter(|line| {
            if line.starts_with('[') {
                inside = *line == "[dependencies]"
                    || line.starts_with("[target.") && line.ends_with(".dependencies]");
            }
            inside && !line.starts_with(['[', '#']) && !line.contains("optional = true")
        })
        .filter_map(|line| Some(line.split_once(" = ")?.0))
        .collect()
}

/// What `page` says of the crates of `direct` that is not so (`DIRECT`).
fn counts(page: &str, words: &str, names_end: Option<&str>, direct: &[&str]) -> Option<String> {
    const NUMBERS: [&str; 13] = [
        "no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
        "eleven", "twelve",
    ];
    let digits = direct.len().to_string();
    let number = NUMBERS
        .get(direct.len())
        .map_or(digits.clone(), |word| (*word).into());
    let words = words.replace("{}", &number).replace("{n}", &digits);
    // One line, and in lower case: a count may begin a sentence.
    let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
    let page = page.to_lowercase();
    let Some((_, after)) = page.split_once(&words.to_lowercase()) else {
        return Some(format!("it must say \"{}\"", words.trim()));
    };
    let names = after.split(names_end?).next()?;
    let missing = direct
        .iter()
        .find(|name| !names.contains(&format!("`{name}`")))?;
    Some(format!(
        "it does not name `{missing}` after \"{}\"",
        words.trim()
    ))
}

/// `cargo xtask openssl`: whether the OpenSSL inside the packages has support and
/// is the newest of its line, today and by OpenSSL's own page.
pub fn openssl(root: &Path) -> Result<(), String> {
    let read = |file: &str| fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"));
    let locked = lock(&read("Cargo.lock")?)?;
    let apart = apart(&locked, &lock(&read(NESTED)?)?);
    if !apart.is_empty() {
        return Err(apart.join("\n"));
    }
    let page = download(RELEASES).map_err(|e| format!("{RELEASES}: {e}"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let today = now.map_err(|e| e.to_string())?.as_secs() / (24 * 60 * 60);
    let said = supported(&locked, &String::from_utf8_lossy(&page), today)?;
    println!("{said}");
    Ok(())
}

/// A row of the table of `RELEASES`: the newest of a line, and until when OpenSSL
/// supports it, as the page writes it and in days since 1970.
struct Release {
    version: [u32; 3],
    end: String,
    last_day: u64,
}

fn version(text: &str) -> Option<[u32; 3]> {
    let numbers: Option<Vec<u32>> = text.split('.').map(|part| part.parse().ok()).collect();
    numbers?.try_into().ok()
}

/// The days from 1970 to a date as `14 May 2027`.
fn days(date: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec", "Jan", "Feb",
    ];
    let [day, month, year] = date.split(' ').collect::<Vec<_>>().try_into().ok()?;
    let (day, year): (u64, u64) = (day.parse().ok()?, year.parse().ok()?);
    let month = MONTHS.iter().position(|name| *name == month)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let february = if leap { 29 } else { 28 };
    let last = [31, 30, 31, 30, 31, 31, 30, 31, 30, 31, 31, february][month];
    (1..=last).contains(&day).then_some(())?;
    let month = month as u64;
    // A year that begins in March has its leap day at the end.
    let year = if month >= 10 {
        year.checked_sub(1)?
    } else {
        year
    };
    let before = 365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5;
    (before + day - 1).checked_sub(719_468)
}

/// The rows of the table of releases: those with an archive or with dates. A link to
/// an archive anywhere else is none, and a row that is not as they are today is an error.
fn releases(page: &str) -> Result<Vec<Release>, String> {
    let changed = || format!("{RELEASES} is not as it was: read it, and correct this check");
    let mut found = Vec::new();
    for row in page.split("<tr").skip(1) {
        let row = row.split("</tr>").next().unwrap_or_default();
        let archives = row.split("/openssl-").skip(1);
        let mut archives = archives.filter_map(|link| link.split_once(".tar.gz\""));
        let archive = archives.next();
        let cells = row.split("<td").skip(1);
        let cells = cells.filter_map(|cell| cell.split_once('>')?.1.split_once("</td>"));
        let dates: Vec<_> = cells
            .filter_map(|(cell, _)| Some((cell.trim(), days(cell.trim())?)))
            .collect();
        if archive.is_none() && dates.is_empty() {
            continue;
        }
        // When it came, and until when it has support.
        let (Some((archive, _)), [_, (end, last_day)]) = (archive, &dates[..]) else {
            return Err(changed());
        };
        found.push(Release {
            version: version(archive).ok_or_else(changed)?,
            end: end.to_string(),
            last_day: *last_day,
        });
    }
    if found.is_empty() {
        return Err(changed());
    }
    Ok(found)
}

/// What `openssl` says of the lock file `locked` and the text of `RELEASES`, `today`
/// days after 1970. The day OpenSSL gives as the end is the last with support.
fn supported(locked: &[Locked], page: &str, today: u64) -> Result<String, String> {
    let mut inside = locked
        .iter()
        .filter(|package| package.name == "openssl-src");
    let (Some(package), None) = (inside.next(), inside.next()) else {
        return Err("Cargo.lock: it must have one openssl-src, and no more".into());
    };
    let ours = package.version.split_once('+');
    let ours = ours
        .and_then(|(_, carried)| version(carried))
        .ok_or("Cargo.lock: openssl-src does not say the version of its OpenSSL")?;
    let releases = releases(page)?;
    let text = |[major, minor, patch]: [u32; 3]| format!("{major}.{minor}.{patch}");
    let newest = releases
        .iter()
        .filter(|release| release.version[..2] == ours[..2])
        .max_by_key(|release| release.version);
    let why = match newest {
        None => "its line has no support".to_string(),
        Some(newest) if newest.version != ours => {
            format!("the newest of its line is {}", text(newest.version))
        }
        Some(newest) if today > newest.last_day => {
            format!("the support of its line ended on {}", newest.end)
        }
        Some(newest) => {
            return Ok(format!(
                "OpenSSL {}, inside the packages, is the newest of its line, with support until {}",
                text(ours),
                newest.end
            ));
        }
    };
    let with_support: Vec<String> = releases
        .iter()
        .filter(|release| today <= release.last_day)
        .map(|release| format!("{} until {}", text(release.version), release.end))
        .collect();
    Err(format!(
        "OpenSSL {} is inside the packages, and {why}. With support, by {RELEASES}: {}. What to \
         do: docs/releases.md, \"OpenSSL in the prebuilt libraries\"",
        text(ours),
        with_support.join(", ")
    ))
}

/// The packages the lock file `nested` must have at the version of `locked`,
/// and does not.
fn apart(locked: &[Locked], nested: &[Locked]) -> Vec<String> {
    let version = |all: &[Locked], name: &str| {
        let found = all.iter().filter(|package| package.name == name);
        let found: Vec<&str> = found.map(|package| package.version.as_str()).collect();
        if found.is_empty() {
            return "none".to_string();
        }
        found.join(" and ")
    };
    ["kmipkit", "openssl-src"]
        .into_iter()
        .filter_map(|name| {
            let (wanted, has) = (version(locked, name), version(nested, name));
            (wanted != has).then(|| {
                format!(
                    "{NESTED}: {name} {has}, and Cargo.lock has {wanted}: raise both \
                     (cargo update -p {name}, in each)"
                )
            })
        })
        .collect()
}

/// The packages of a `Cargo.lock`.
fn lock(text: &str) -> Result<Vec<Locked>, String> {
    let mut found: Vec<Locked> = Vec::new();
    for line in text.lines() {
        if line == "[[package]]" {
            found.push(Locked {
                name: String::new(),
                version: String::new(),
                sourced: false,
            });
            continue;
        }
        let Some(package) = found.last_mut() else {
            continue;
        };
        let value = |key: &str| {
            line.strip_prefix(key)
                .and_then(|rest| rest.strip_prefix(" = \""))
                .and_then(|rest| rest.strip_suffix('"'))
                .map(str::to_string)
        };
        if let Some(name) = value("name") {
            package.name = name;
        } else if let Some(version) = value("version") {
            package.version = version;
        } else if line.starts_with("source = ") {
            package.sourced = true;
        }
    }
    if found.is_empty()
        || found
            .iter()
            .any(|p| p.name.is_empty() || p.version.is_empty())
    {
        return Err("Cargo.lock: not a lock file as this check reads one".into());
    }
    Ok(found)
}

/// The versions and counts the page states that `locked` contradicts.
fn mentions(page: &str, locked: &[Locked]) -> Vec<String> {
    let mut found = Vec::new();
    let versions = |name: &str| {
        locked
            .iter()
            .filter(|p| p.name == name)
            .map(|p| p.version.as_str())
            .collect::<Vec<_>>()
    };
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    // `<crate> v<version>`, as `cargo tree` writes a package.
    for (at, _) in page.match_indices(" v") {
        let name_start = page[..at].rfind(|c: char| !is_name(c)).map_or(0, |i| i + 1);
        let name = &page[name_start..at];
        let rest = &page[at + 2..];
        let version: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
            .collect();
        if name.is_empty() || !version.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        let known = versions(name);
        if !known.contains(&version.as_str()) {
            found.push(lock_says(name, &version, &known));
        }
    }
    // `` `<crate>` (<version> in `Cargo.lock`) ``.
    for (at, _) in page.match_indices(" in `Cargo.lock`)") {
        let Some(open) = page[..at].rfind("` (") else {
            continue;
        };
        let version = &page[open + 3..at];
        let Some(name_start) = page[..open].rfind('`') else {
            continue;
        };
        let name = &page[name_start + 1..open];
        if version.contains(char::is_whitespace) || !name.chars().all(is_name) {
            continue;
        }
        let known = versions(name);
        let matches = known
            .iter()
            .any(|v| *v == version || v.split_once('+').is_some_and(|(_, meta)| meta == version));
        if !matches {
            found.push(lock_says(name, version, &known));
        }
    }
    // The count of the packages.
    let prose = page.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = |after: &str| -> Option<usize> {
        let start = prose.find(after)? + after.len();
        prose[start..].split_whitespace().next()?.parse().ok()
    };
    let workspace = locked.iter().filter(|p| !p.sourced).count();
    let stated = (
        count("`Cargo.lock` lists"),
        count("packages: the"),
        count("of this workspace and"),
    );
    if stated
        != (
            Some(locked.len()),
            Some(workspace),
            Some(locked.len() - workspace),
        )
    {
        found.push(format!(
            "it must say \"`Cargo.lock` lists {} packages: the {workspace} of this workspace and \
             {} from crates.io\"",
            locked.len(),
            locked.len() - workspace
        ));
    }
    found
}

fn lock_says(name: &str, version: &str, known: &[&str]) -> String {
    if known.is_empty() {
        format!("`{name} {version}`: no package `{name}` in Cargo.lock")
    } else {
        format!(
            "`{name} {version}`: Cargo.lock has {name} {}",
            known.join(", ")
        )
    }
}

/// Each `cargo tree` command of the page that is followed by a `text`
/// block, with the block.
fn trees(page: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = page.lines().collect();
    let mut found = Vec::new();
    for (i, window) in lines.windows(5).enumerate() {
        let [open, command, close, blank, text] = window else {
            continue;
        };
        if *open != "```bash"
            || !command.starts_with("cargo tree ")
            || *close != "```"
            || !blank.is_empty()
            || *text != "```text"
        {
            continue;
        }
        let block: Vec<&str> = lines[i + 5..]
            .iter()
            .take_while(|line| **line != "```")
            .copied()
            .collect();
        found.push((command.to_string(), block.join("\n")));
    }
    found
}

/// The output of a `cargo tree` command, without the paths of the packages
/// of the workspace.
fn run(root: &Path, command: &str) -> Result<String, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let args: Vec<&str> = command.split_whitespace().skip(1).collect();
    let output = Command::new(cargo)
        .args(&args)
        // CI sets CARGO_TERM_COLOR=always; the page has no colours.
        .env("CARGO_TERM_COLOR", "never")
        .current_dir(root)
        .output()
        .map_err(|e| format!("`{command}`: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`{command}` failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let prefix = format!(" ({}", root.display());
    Ok(text
        .lines()
        .map(|line| match line.find(&prefix) {
            Some(at) if line.ends_with(')') => &line[..at],
            _ => line,
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = "version = 4\n\n\
        [[package]]\nname = \"kmipkit\"\nversion = \"0.1.0\"\ndependencies = [\n \"zeroize\",\n]\n\n\
        [[package]]\nname = \"openssl-src\"\nversion = \"400.0.3+4.0.4\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
        [[package]]\nname = \"zeroize\"\nversion = \"1.9.2\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

    #[test]
    fn versions_and_counts_are_compared() {
        let locked = lock(LOCK).unwrap();
        assert_eq!(locked.len(), 3);
        assert!(!locked[0].sourced && locked[2].sourced);
        let right = "kmipkit v0.1.0\n└── zeroize v1.9.2\n\n`openssl-src` (400.0.3+4.0.4 in \
                     `Cargo.lock`), OpenSSL of `openssl-src` (4.0.4 in `Cargo.lock`).\n\
                     `Cargo.lock` lists 3 packages: the 1 of this workspace and 2 from\n\
                     crates.io.";
        assert_eq!(mentions(right, &locked), Vec::<String>::new());
        let wrong = right
            .replace("v1.9.2", "v1.9.1")
            .replace("(4.0.4", "(4.0.3")
            .replace("the 1 of", "the 2 of");
        let found = mentions(&wrong, &locked);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found[0].contains("Cargo.lock has zeroize 1.9.2"));
    }

    #[test]
    fn the_crates_of_the_library_are_counted_and_named() {
        let manifest = "[package]\nname = \"x\"\n\n[dependencies]\n# A note.\nlog = \"0.4\"\n\
                        tokio = { version = \"1\", optional = true }\nopenssl = \"0.10\"\n\n\
                        [target.'cfg(unix)'.dependencies]\nnix = \"0.32\"\n\n\
                        [dev-dependencies]\njosekit = \"0.11\"\n";
        let direct = direct(manifest);
        assert_eq!(direct, ["log", "openssl", "nix"]);
        let said = |page: &str| counts(page, "It has {} crates: ", Some(". "), &direct);
        assert_eq!(
            said("Three.\nIt has three\ncrates: `openssl`, `nix` and\n`log`. More."),
            None
        );
        assert_eq!(
            said("It has one crates: `log`.").unwrap(),
            "it must say \"It has three crates:\""
        );
        assert_eq!(
            said("It has three crates: `log` and `nix`. And `openssl`.").unwrap(),
            "it does not name `openssl` after \"It has three crates:\""
        );
        assert_eq!(
            counts("there are 3 of them", "are {n} of", None, &direct),
            None
        );
    }

    #[test]
    fn the_other_lock_has_the_same_openssl() {
        let locked = lock(LOCK).unwrap();
        assert_eq!(apart(&locked, &locked), Vec::<String>::new());
        let older = lock(&LOCK.replace("400.0.3+4.0.4", "400.0.2+4.0.3")).unwrap();
        let found = apart(&locked, &older);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("openssl-src 400.0.2+4.0.3, and Cargo.lock has 400.0.3+4.0.4"));
        // The same, and another besides: which one is inside is not known.
        let second = "\n[[package]]\nname = \"openssl-src\"\nversion = \"300.6.3+3.6.3\"\n";
        let both = lock(&format!("{LOCK}{second}")).unwrap();
        let found = apart(&locked, &both);
        assert!(
            found[0].contains("openssl-src 400.0.3+4.0.4 and 300.6.3+3.6.3, and"),
            "{found:?}"
        );
        let refused = supported(&both, "", 0).unwrap_err();
        assert!(refused.contains("one openssl-src"), "{refused}");
    }

    /// A row as OpenSSL writes them.
    fn row(version: &str, end: &str) -> String {
        let file = format!("openssl-{version}.tar.gz");
        let link = format!("https://example.com/openssl-{version}/{file}");
        format!(
            "<tr>\n<td>a line</td>\n<td><a href=\"{link}\">{file}</a></td>\n<td>52.7MiB</td>\n\
             <td>01 Dec 2026</td>\n<td>{end}</td>\n<td class=\"text-base\">\
             (<a href=\"{link}.asc\">PGP</a>)</td>\n</tr>\n"
        )
    }

    #[test]
    fn an_openssl_without_support_or_behind_is_refused() {
        let locked = lock(LOCK).unwrap();
        let today = days("28 Dec 2026").unwrap();
        let said = |page: &str, today| supported(&locked, page, today);
        let other = row("4.1.1", "23 Nov 2027") + &row("3.5.10", "08 Apr 2030");
        let ours = row("4.0.4", "14 May 2027");
        let page = format!("<table><tr><th>Series</th></tr>{other}{ours}</table>");

        let right = said(&page, today).unwrap();
        assert!(right.ends_with("with support until 14 May 2027"), "{right}");
        // Its last day, and the day after, when the page has its row still.
        let last = days("14 May 2027").unwrap();
        said(&page, last).unwrap();
        let ended = said(&page, last + 1).unwrap_err();
        assert!(
            ended.contains("the support of its line ended on 14 May 2027"),
            "{ended}"
        );
        assert!(!ended.contains("4.0.4 until"), "{ended}");

        let gone = said(&other, today).unwrap_err();
        assert!(gone.contains("its line has no support"), "{gone}");
        // One that is newer, alone, before or after a row of ours, and by number: 10 is after 4.
        let newer = row("4.0.10", "14 May 2027");
        for page in [
            newer.clone(),
            format!("{newer}{ours}"),
            format!("{ours}{newer}"),
        ] {
            let behind = said(&page, today).unwrap_err();
            assert!(
                behind.contains("the newest of its line is 4.0.10"),
                "{behind}"
            );
        }
        // A link that is not in the table is no release with support.
        let notice =
            "<p><a href=\"https://example.com/openssl-4.0.4/openssl-4.0.4.tar.gz\">old</a></p>";
        for page in [format!("{notice}{newer}"), format!("{newer}{notice}")] {
            said(&page, today).unwrap_err();
        }

        // A page that changed is not a page with nothing wrong.
        for page in [
            "<p>openssl-4.0.4.zip</p>",
            &ours.replace("14 May 2027", "spring"),
            &ours.replace("4.0.4", "4.0"),
            // One row that changed, beside one that did not.
            &format!("{ours}{}", newer.replace(".tar.gz\"", ".tar.gz'")),
            &format!("{ours}{}", newer.replace(".tar.gz", ".tar.xz")),
        ] {
            let changed = said(page, today).unwrap_err();
            assert!(changed.contains("is not as it was"), "{changed}");
        }
        assert!(supported(&[], &page, today).is_err());
    }

    #[test]
    fn dates_are_days_since_1970() {
        for (date, wanted) in [
            ("01 Jan 1970", Some(0)),
            ("29 Feb 2028", Some(21_243)),
            ("01 Mar 2028", Some(21_244)),
            ("14 May 2027", Some(20_952)),
            ("29 Feb 2027", None),
            ("29 Feb 2100", None),
            ("31 Apr 2027", None),
            ("00 May 2027", None),
            ("31 Dec 1969", None),
            ("14 May", None),
            ("52.7MiB", None),
        ] {
            assert_eq!(days(date), wanted, "{date}");
        }
    }

    #[test]
    fn tree_blocks_are_found() {
        let page = "a\n```bash\ncargo tree -p x\n```\n\n```text\nx v1\n└── y v2\n```\n";
        assert_eq!(
            trees(page),
            [("cargo tree -p x".to_string(), "x v1\n└── y v2".to_string())]
        );
    }
}
