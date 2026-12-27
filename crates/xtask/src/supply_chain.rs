//! Whether `docs/evaluating/supply-chain.md` still says what `Cargo.lock`
//! says. Part of `cargo xtask check`:
//!
//! - each `cargo tree ...` command of the page that is followed by a
//!   ```` ```text ```` block is run, and its output must be that block (the
//!   path cargo prints after a package of the workspace left out);
//! - each `<crate> v<version>` of the page, and each `` `<crate>` (<version>
//!   in `Cargo.lock`) ``, must be a package of `Cargo.lock` at that version
//!   (or, for the second, the build metadata of it: `openssl-src`'s
//!   `300.6.1+3.6.3` carries OpenSSL 3.6.3);
//! - the sentence that counts the packages of `Cargo.lock` must count them;
//! - each page of `DIRECT` must count and name the crates that the library
//!   depends on without a feature.
//!
//! And the `Cargo.lock` of what runs in Kubernetes, a project of its own, has
//! the `kmipkit` and the `openssl-src` of this one: its image says so.
//!
//! The other numbers of the page are prose that a person writes from the
//! trees; the trees and versions they are written from are what is checked.

use std::fs;
use std::path::Path;
use std::process::Command;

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

/// The crates a manifest depends on, but the optional ones.
fn direct(manifest: &str) -> Vec<&str> {
    manifest
        .lines()
        .skip_while(|line| *line != "[dependencies]")
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.starts_with('#') && !line.contains("optional = true"))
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

/// The packages the lock file `nested` must have at the version of `locked`,
/// and does not.
fn apart(locked: &[Locked], nested: &[Locked]) -> Vec<String> {
    let version = |all: &[Locked], name: &str| {
        let found = all.iter().find(|package| package.name == name);
        found.map_or("none".to_string(), |package| package.version.clone())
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
        [[package]]\nname = \"openssl-src\"\nversion = \"300.6.1+3.6.3\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
        [[package]]\nname = \"zeroize\"\nversion = \"1.9.2\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

    #[test]
    fn versions_and_counts_are_compared() {
        let locked = lock(LOCK).unwrap();
        assert_eq!(locked.len(), 3);
        assert!(!locked[0].sourced && locked[2].sourced);
        let right = "kmipkit v0.1.0\n└── zeroize v1.9.2\n\n`openssl-src` (300.6.1+3.6.3 in \
                     `Cargo.lock`), OpenSSL of `openssl-src` (3.6.3 in `Cargo.lock`).\n\
                     `Cargo.lock` lists 3 packages: the 1 of this workspace and 2 from\n\
                     crates.io.";
        assert_eq!(mentions(right, &locked), Vec::<String>::new());
        let wrong = right
            .replace("v1.9.2", "v1.9.1")
            .replace("(3.6.3", "(3.6.2")
            .replace("the 1 of", "the 2 of");
        let found = mentions(&wrong, &locked);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found[0].contains("Cargo.lock has zeroize 1.9.2"));
    }

    #[test]
    fn the_crates_of_the_library_are_counted_and_named() {
        let manifest = "[package]\nname = \"x\"\n\n[dependencies]\n# A note.\nlog = \"0.4\"\n\
                        tokio = { version = \"1\", optional = true }\nopenssl = \"0.10\"\n\n\
                        [dev-dependencies]\njosekit = \"0.11\"\n";
        let direct = direct(manifest);
        assert_eq!(direct, ["log", "openssl"]);
        let said = |page: &str| counts(page, "It has {} crates: ", Some(". "), &direct);
        assert_eq!(
            said("Two.\nIt has two\ncrates: `openssl` and\n`log`. More."),
            None
        );
        assert_eq!(
            said("It has one crates: `log`.").unwrap(),
            "it must say \"It has two crates:\""
        );
        assert_eq!(
            said("It has two crates: `log`. And `openssl`.").unwrap(),
            "it does not name `openssl` after \"It has two crates:\""
        );
        assert_eq!(
            counts("there are 2 of them", "are {n} of", None, &direct),
            None
        );
    }

    #[test]
    fn the_other_lock_has_the_same_openssl() {
        let locked = lock(LOCK).unwrap();
        assert_eq!(apart(&locked, &locked), Vec::<String>::new());
        let older = lock(&LOCK.replace("300.6.1+3.6.3", "300.6.0+3.6.2")).unwrap();
        let found = apart(&locked, &older);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("openssl-src 300.6.0+3.6.2, and Cargo.lock has 300.6.1+3.6.3"));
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
