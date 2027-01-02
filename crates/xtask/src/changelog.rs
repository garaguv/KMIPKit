//! `cargo xtask changelog --since REV`: every package whose shipped code
//! changed since `REV` has a line more for its changelog.
//!
//! A change to a package adds a file to `docs/changes` in the same commit
//! (`docs/releases.md`, "Writing down a change"), or a line under *Unreleased*
//! in its changelog. This finds the packages whose code changed
//! between `REV` and the working tree and fails for each that has neither.
//! Tests, examples and documentation are not shipped code. A
//! commit in the range with a line `Changelog: none` in its message says that
//! its change needs no line (a comment, a rename nobody can see): the files
//! only such commits touched are left out, and the rest is still checked.
//!
//! `cargo xtask changelog gather`, when a release is prepared: moves what those
//! files say under *Unreleased* of each package they name, and deletes them.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::release::{self, is_link_definition};

/// A package: its changelog, and whether a path is part of its shipped code.
struct Package {
    changelog: &'static str,
    ships: fn(&str) -> bool,
}

const PACKAGES: &[Package] = &[
    Package {
        changelog: "crates/kmipkit/CHANGELOG.md",
        ships: |path| path.starts_with("crates/kmipkit/src/"),
    },
    Package {
        changelog: "crates/kmipkit-ffi/CHANGELOG.md",
        ships: |path| {
            path.starts_with("crates/kmipkit-ffi/src/")
                || path.starts_with("crates/kmipkit-ffi/include/")
        },
    },
    Package {
        changelog: "crates/kmipkit-agility/CHANGELOG.md",
        ships: |path| path.starts_with("crates/kmipkit-agility/src/"),
    },
    Package {
        changelog: "crates/kmipkit-agility-ffi/CHANGELOG.md",
        ships: |path| {
            path.starts_with("crates/kmipkit-agility-ffi/src/")
                || path.starts_with("crates/kmipkit-agility-ffi/include/")
        },
    },
    Package {
        changelog: "crates/kmipkit-probe/CHANGELOG.md",
        ships: |path| path.starts_with("crates/kmipkit-probe/src/"),
    },
    Package {
        changelog: "crates/kmipkit-cli/CHANGELOG.md",
        ships: |path| path.starts_with("crates/kmipkit-cli/src/"),
    },
    Package {
        changelog: "bindings/cpp/CHANGELOG.md",
        ships: |path| {
            path.starts_with("bindings/cpp/include/")
                || path.starts_with("bindings/cpp/src/")
                || path == "bindings/cpp/CMakeLists.txt"
        },
    },
    Package {
        changelog: "bindings/go/CHANGELOG.md",
        ships: |path| {
            path.starts_with("bindings/go/")
                && !path.starts_with("bindings/go/examples/")
                && !path.ends_with("_test.go")
                && [".go", ".c", ".h"].iter().any(|end| path.ends_with(end))
        },
    },
    Package {
        changelog: "bindings/node/CHANGELOG.md",
        ships: |path| {
            path.starts_with("bindings/node/src/") || path.starts_with("bindings/node/native/")
        },
    },
    Package {
        changelog: "bindings/node-agility/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/node-agility/src/"),
    },
    Package {
        changelog: "bindings/java/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/java/src/main/"),
    },
    Package {
        changelog: "bindings/csharp/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/csharp/src/"),
    },
    Package {
        changelog: "bindings/java-agility/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/java-agility/src/main/"),
    },
    Package {
        changelog: "bindings/csharp-agility/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/csharp-agility/src/"),
    },
    Package {
        changelog: "bindings/java-spring-boot/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/java-spring-boot/src/main/"),
    },
    Package {
        changelog: "ides/vscode/CHANGELOG.md",
        ships: |path| {
            path.starts_with("ides/vscode/")
                && !path.starts_with("ides/vscode/test/")
                && path != "ides/vscode/package-lock.json"
        },
    },
    Package {
        changelog: "ides/jetbrains/CHANGELOG.md",
        ships: |path| path.starts_with("ides/jetbrains/src/main/"),
    },
    Package {
        changelog: "bindings/go-terraform/CHANGELOG.md",
        ships: |path| {
            path.starts_with("bindings/go-terraform/")
                && !path.ends_with("_test.go")
                && path.ends_with(".go")
        },
    },
    Package {
        changelog: "crates/kmipkit-kubernetes/CHANGELOG.md",
        ships: |path| {
            ["src/", "manifests/", "Dockerfile"]
                .iter()
                .any(|part| path.starts_with(&format!("crates/kmipkit-kubernetes/{part}")))
        },
    },
    Package {
        changelog: "crates/kmipkit-pkcs11/CHANGELOG.md",
        // With the sources of others that it compiles as its own.
        ships: |path| {
            path.starts_with("crates/kmipkit-pkcs11/src/")
                || path.starts_with("crates/kmipkit-probe/src/logs/")
                || path == "crates/kmipkit-ffi/src/stack.rs"
                || path == "crates/kmipkit-ffi/src/loaded.rs"
                || path == "crates/kmipkit-cli/src/server.rs"
        },
    },
    Package {
        changelog: "bindings/csharp-aspnetcore/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/csharp-aspnetcore/src/"),
    },
    Package {
        changelog: "bindings/cpp-agility/CHANGELOG.md",
        ships: |path| {
            path.starts_with("bindings/cpp-agility/include/")
                || path.starts_with("bindings/cpp-agility/src/")
                || path == "bindings/cpp-agility/CMakeLists.txt"
        },
    },
    Package {
        changelog: "bindings/python-agility/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/python-agility/src/"),
    },
    Package {
        changelog: "bindings/go-agility/CHANGELOG.md",
        ships: |path| {
            path.starts_with("bindings/go-agility/")
                && !path.starts_with("bindings/go-agility/examples/")
                && !path.ends_with("_test.go")
                && [".go", ".c", ".h"].iter().any(|end| path.ends_with(end))
        },
    },
    Package {
        changelog: "bindings/python/CHANGELOG.md",
        ships: |path| path.starts_with("bindings/python/src/"),
    },
];

/// The packages whose code changed and which do not say so,
/// given the paths that changed and those with lines added.
pub(crate) fn missing(changed: &[String], added: &[String]) -> Vec<&'static str> {
    PACKAGES
        .iter()
        .filter(|package| changed.iter().any(|path| (package.ships)(path)))
        .filter(|package| !added.iter().any(|path| path == package.changelog))
        .map(|package| package.changelog)
        .collect()
}

pub(crate) fn git(root: &Path, arguments: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .current_dir(root)
        .args(arguments)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {} failed: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Where a change waits for the release that gathers it: a file for each, so
/// that no two branches write in the same one. As deep as every `CHANGELOG.md`,
/// so that a link is right in both.
pub(crate) const CHANGES: &str = "docs/changes";

/// The headings of a changelog, in their order.
const HEADINGS: [&str; 6] = [
    "### Added",
    "### Changed",
    "### Deprecated",
    "### Removed",
    "### Fixed",
    "### Security",
];

/// A file of `docs/changes`.
pub(crate) struct Change {
    file: String,
    /// Its place in `HEADINGS`.
    heading: usize,
    /// The changelogs it goes in.
    changelogs: Vec<&'static str>,
    text: String,
}

fn parse(name: &str, text: &str) -> Result<Change, String> {
    let file = format!("{CHANGES}/{name}");
    let words = name.strip_suffix(".md").unwrap_or_default();
    if !words.bytes().any(|b| b.is_ascii_lowercase())
        || !words
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!(
            "{file}: its name is the words of the change, in lower case and with `-` between \
             them: listener-crl-file.md"
        ));
    }
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default().trim_end();
    let (heading, names) = first.split_once(": ").ok_or_else(|| {
        format!(
            "{file}: the first line is the heading and the packages, `Fixed: java, csharp`, and \
             is `{first}`"
        )
    })?;
    let heading = HEADINGS
        .iter()
        .position(|known| known[4..] == *heading)
        .ok_or_else(|| {
            let known = HEADINGS.map(|known| &known[4..]).join(", ");
            format!("{file}: `{heading}` is not a heading of a changelog: {known}")
        })?;
    let mut changelogs = Vec::new();
    for name in names.split(',').map(str::trim) {
        let package = release::PACKAGES
            .iter()
            .find(|package| package.name == name)
            .ok_or_else(|| {
                let known = release::PACKAGES.map(|package| package.name).join(", ");
                format!("{file}: there is no package `{name}`: {known}")
            })?;
        if changelogs.contains(&package.changelog) {
            return Err(format!("{file}: `{name}` is there twice"));
        }
        changelogs.push(package.changelog);
    }
    let body: Vec<&str> = lines.map(str::trim_end).collect();
    let text = body.join("\n").trim_matches('\n').to_string();
    if !text.starts_with("- ")
        || !text
            .lines()
            .all(|line| line.is_empty() || line.starts_with("- ") || line.starts_with("  "))
    {
        return Err(format!(
            "{file}: under its first line goes the text as in the changelog: `- ` and, in the \
             lines that follow, two spaces"
        ));
    }
    Ok(Change {
        file,
        heading,
        changelogs,
        text,
    })
}

/// The links of a change that would not be right in every changelog.
// shortcut: `](` in a piece of code is taken for a link, until a change needs to write one.
fn wrong_links<'a>(root: &Path, text: &'a str) -> Vec<&'a str> {
    let targets = text.split("](").skip(1).filter_map(|rest| {
        let target = rest.split(')').next()?;
        (!target.contains("://")).then_some(target)
    });
    targets
        .filter(|target| {
            let path = target.split('#').next().unwrap_or_default();
            let leads = crate::site::resolve(CHANGES, path)
                .is_some_and(|to| !to.starts_with(CHANGES) && root.join(to).exists());
            !(path.starts_with("../../") && leads)
        })
        .collect()
}

/// The changes that wait in the tree, by the name of their file, or all that is
/// wrong in them, one line each.
pub(crate) fn changes(root: &Path) -> Result<Vec<Change>, Vec<String>> {
    let folder = root.join(CHANGES);
    // Gathered, there is none: git keeps no empty folder.
    if !folder.exists() {
        return Ok(Vec::new());
    }
    let one = |e: std::io::Error| vec![format!("{CHANGES}: {e}")];
    let mut names = Vec::new();
    for entry in fs::read_dir(&folder).map_err(one)? {
        names.push(
            entry
                .map_err(one)?
                .file_name()
                .to_string_lossy()
                .into_owned(),
        );
    }
    names.sort();
    let (mut found, mut wrong) = (Vec::new(), Vec::new());
    for name in names {
        let text = fs::read_to_string(folder.join(&name));
        let text = text.map_err(|e| format!("{CHANGES}/{name}: {e}"));
        match text.and_then(|text| parse(&name, &text)) {
            Ok(change) => {
                wrong.extend(wrong_links(root, &change.text).into_iter().map(|link| {
                    format!(
                        "{}: the link `{link}` has to lead to a file of the repository and begin \
                         with `../../`, which is its root from here and from every changelog",
                        change.file
                    )
                }));
                found.push(change);
            }
            Err(problem) => wrong.push(problem),
        }
    }
    if wrong.is_empty() {
        Ok(found)
    } else {
        Err(wrong)
    }
}

/// Whether a change waits for the package of `changelog`.
pub(crate) fn waits(changes: &[Change], changelog: &str) -> bool {
    changes
        .iter()
        .any(|change| change.changelogs.contains(&changelog))
}

/// The text of `changelog` with the changes that name it at the end of their
/// heading, under *Unreleased*.
pub(crate) fn gathered(text: &str, changelog: &str, changes: &[Change]) -> Result<String, String> {
    let mut lines: Vec<&str> = text.lines().collect();
    let its = |change: &&Change| change.changelogs.contains(&changelog);
    for change in changes.iter().filter(its) {
        let start = lines
            .iter()
            .position(|line| line.starts_with("## [Unreleased]"))
            .ok_or_else(|| format!("{changelog}: no `## [Unreleased]` section"))?
            + 1;
        let end = lines[start..]
            .iter()
            .position(|line| line.starts_with("## ") || is_link_definition(line))
            .map_or(lines.len(), |at| start + at);
        let place = |line: &str| HEADINGS.iter().position(|known| line.trim_end() == *known);
        let own = (start..end).find(|at| place(lines[*at]) == Some(change.heading));
        // The end of its heading or, without one, where it goes among the others.
        let mut at = match own {
            Some(own) => (own + 1..end).find(|at| lines[*at].starts_with("### ")),
            None => (start..end).find(|at| place(lines[*at]) > Some(change.heading)),
        }
        .unwrap_or(end);
        while lines[at - 1].trim().is_empty() {
            at -= 1;
        }
        let mut new = Vec::new();
        if own.is_none() {
            new.extend(["", HEADINGS[change.heading]]);
        }
        if own.is_none_or(|own| own + 1 == at) {
            new.push("");
        }
        new.extend(change.text.lines());
        if lines.get(at).is_some_and(|line| !line.trim().is_empty()) {
            new.push("");
        }
        lines.splice(at..at, new);
    }
    Ok(lines.join("\n") + "\n")
}

/// The same with the changes that wait at a revision, whose files and folders
/// `show` gives as `git show` does.
pub(crate) fn gathered_at(
    text: &str,
    changelog: &str,
    show: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    // The first two lines are the name of the folder and an empty one.
    let names = show(CHANGES).unwrap_or_default();
    let changes: Option<Vec<Change>> = names
        .lines()
        .skip(2)
        .map(|name| parse(name, &show(&format!("{CHANGES}/{name}"))?).ok())
        .collect();
    gathered(text, changelog, &changes?).ok()
}

fn gather(root: &Path) -> Result<(), String> {
    let changes = changes(root).map_err(|wrong| wrong.join("\n"))?;
    // All are made before any is written: a failure leaves nothing by half.
    let mut texts = Vec::new();
    for package in &release::PACKAGES {
        let file = package.changelog;
        if waits(&changes, file) {
            let text = fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"))?;
            texts.push((file, gathered(&text, file, &changes)?));
        }
    }
    for (file, text) in &texts {
        fs::write(root.join(file), text).map_err(|e| format!("{file}: {e}"))?;
    }
    for Change { file, .. } in &changes {
        fs::remove_file(root.join(file)).map_err(|e| format!("{file}: {e}"))?;
    }
    println!(
        "changelog: {} change(s) of {CHANGES} are now under Unreleased of {} changelog(s)",
        changes.len(),
        texts.len()
    );
    Ok(())
}

pub fn run(root: &Path, arguments: &[String]) -> Result<(), String> {
    let since = match arguments {
        [what] if what == "gather" => return gather(root),
        [flag, since] if flag == "--since" => since,
        _ => return Err("usage: cargo xtask changelog --since REV | gather".into()),
    };
    let changes = changes(root).map_err(|wrong| wrong.join("\n"))?;
    // What the commits that need no line touched, and what the others did.
    let (mut exempt, mut told) = (BTreeSet::new(), BTreeSet::new());
    let range = format!("{since}..HEAD");
    for commit in git(root, &["rev-list", "--no-merges", &range])?.lines() {
        let message = git(root, &["show", "-s", "--format=%B", commit])?;
        let none = message
            .lines()
            .any(|line| line.trim().eq_ignore_ascii_case("Changelog: none"));
        let files = git(
            root,
            &["show", "--no-renames", "--name-only", "--format=", commit],
        )?;
        let touched = if none { &mut exempt } else { &mut told };
        touched.extend(files.lines().map(str::to_owned));
    }
    let (mut changed, mut added) = (Vec::new(), Vec::new());
    for line in git(root, &["diff", "--no-renames", "--numstat", since])?.lines() {
        let mut columns = line.splitn(3, '\t');
        let (Some(lines), Some(path)) = (columns.next(), columns.nth(1)) else {
            return Err(format!("git diff --numstat: not understood: `{line}`"));
        };
        if lines != "0" {
            added.push(path.to_owned());
        }
        if told.contains(path) || !exempt.contains(path) {
            changed.push(path.to_owned());
        }
    }
    for change in &changes {
        if added.contains(&change.file) {
            added.extend(change.changelogs.iter().map(|file| (*file).to_string()));
        }
    }
    let missing = missing(&changed, &added);
    if missing.is_empty() {
        println!("changelog: ok (every package whose code changed since {since} says so)");
        return Ok(());
    }
    Err(format!(
        "the code of these packages changed since {since}, and nothing says so for their changelogs: {}. \
         Add a file to {CHANGES} (docs/releases.md, \"Writing down a change\") and \
         `git add` it, or write `Changelog: none` in the commit message if the change needs none.",
        missing.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(list: &[&str]) -> Vec<String> {
        list.iter().map(|path| (*path).to_owned()).collect()
    }

    #[test]
    fn code_without_its_changelog_is_found() {
        let changed = paths(&["crates/kmipkit/src/lib.rs", "bindings/go/client.go"]);
        assert_eq!(
            missing(&changed, &changed),
            ["crates/kmipkit/CHANGELOG.md", "bindings/go/CHANGELOG.md"]
        );
        let changed = paths(&["crates/kmipkit/src/lib.rs", "crates/kmipkit/CHANGELOG.md"]);
        assert!(missing(&changed, &changed).is_empty());
    }

    #[test]
    fn a_source_of_two_packages_is_in_both_changelogs() {
        let changed = paths(&["crates/kmipkit-cli/src/server.rs"]);
        assert_eq!(
            missing(&changed, &changed),
            [
                "crates/kmipkit-cli/CHANGELOG.md",
                "crates/kmipkit-pkcs11/CHANGELOG.md"
            ]
        );
    }

    #[test]
    fn tests_examples_and_docs_are_not_shipped_code() {
        let changed = paths(&[
            "crates/kmipkit/tests/connection.rs",
            "bindings/go/kmipkit_test.go",
            "bindings/go/examples/basic/main.go",
            "bindings/java/src/test/java/A.java",
            "bindings/csharp/tests/KmipKit.Tests/ClientTest.cs",
            "bindings/csharp/examples/Quickstart.cs",
            "bindings/csharp-agility/examples/Common.cs",
            "bindings/python/tests/test_a.py",
            "bindings/cpp/tests/test_client.cpp",
            "bindings/cpp/examples/quickstart.cpp",
            "docs/rust/keys.md",
            "verifications/runners/rust/src/main.rs",
        ]);
        assert!(missing(&changed, &changed).is_empty());
    }

    /// A commit that needs no line says it for itself, and a changelog that
    /// only lost lines says nothing.
    #[test]
    fn each_commit_is_exempt_on_its_own() {
        let dir = std::env::temp_dir().join(format!("xtask-changelog-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        git(&dir, &["init", "-q"]).unwrap();
        let commit = |file: &str, text: &str, message: &str| {
            let path = dir.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
            git(&dir, &["add", "."]).unwrap();
            let named = ["-c", "user.name=t", "-c", "user.email=t@localhost"];
            let signing = ["-c", "commit.gpgSign=false", "commit", "-q", "-m", message];
            git(&dir, &[&named[..], &signing[..]].concat()).unwrap();
            git(&dir, &["rev-parse", "HEAD"]).unwrap().trim().to_owned()
        };
        let check = |since: &str| run(&dir, &["--since".to_owned(), since.to_owned()]);
        let (rust, go) = ("crates/kmipkit/src/lib.rs", "bindings/go/client.go");
        let changelog = "bindings/go/CHANGELOG.md";
        let first = commit(changelog, "a\nb\n", "x");
        let exempt = commit(rust, "1", "x\n\nChangelog: none");
        assert_eq!(check(&first), Ok(()));
        commit(go, "1", "x");
        let error = check(&first).unwrap_err();
        assert!(
            error.contains(changelog) && !error.contains("crates/"),
            "{error}"
        );
        commit(changelog, "a\n", "x");
        assert!(check(&first).is_err());
        commit(changelog, "a\nb\nc\n", "x");
        assert_eq!(check(&first), Ok(()));
        // The same file, in a commit that says nothing.
        commit(rust, "2", "x");
        assert!(check(&exempt).is_err());
        // A file of docs/changes says it for the packages it names.
        let last = commit(go, "2", "x");
        let node = "bindings/node/src/a.ts";
        commit(node, "1", "x");
        commit("docs/changes/a.md", "Fixed: go\n\n- A.\n", "x");
        let error = check(&last).unwrap_err();
        assert!(
            error.contains("bindings/node/") && !error.contains("bindings/go/"),
            "{error}"
        );
        commit("docs/changes/a.md", "Fixed: go, node\n\n- A.\n", "x");
        assert_eq!(check(&last), Ok(()));
        // Once it was there, it says nothing of what comes later.
        let last = commit("other", "1", "x");
        commit(go, "3", "x");
        assert!(check(&last).is_err());
        commit("docs/changes/b.md", "Fixes: go\n\n- A.\n", "x");
        let error = check(&last).unwrap_err();
        assert!(error.contains("docs/changes/b.md: `Fixes`"), "{error}");
        fs::remove_dir_all(dir).unwrap();
    }

    const GO: &str = "bindings/go/CHANGELOG.md";

    fn gathered_in(text: &str, files: &[(&str, &str)]) -> String {
        let changes: Vec<Change> = files
            .iter()
            .map(|(name, text)| parse(name, text).unwrap())
            .collect();
        gathered(text, GO, &changes).unwrap()
    }

    #[test]
    fn a_change_goes_at_the_end_of_its_heading() {
        let text = "# C\n\n## [Unreleased]\n\n### Added\n\n- a\n  b\n\n### Fixed\n\n- c\n\n\
                    ## [1.0.0] - 2027-01-02\n\n### Added\n\n- old\n";
        let files = [
            ("a.md", "Added: go\n\n- one\n  more\n"),
            ("b.md", "Fixed: java, go\n- two\n"),
            ("c.md", "Added: go, rust\r\n\r\n- three\r\n"),
            ("d.md", "Added: rust\n\n- not of Go\n"),
        ];
        assert_eq!(
            gathered_in(text, &files),
            "# C\n\n## [Unreleased]\n\n### Added\n\n- a\n  b\n- one\n  more\n- three\n\n\
             ### Fixed\n\n- c\n- two\n\n## [1.0.0] - 2027-01-02\n\n### Added\n\n- old\n"
        );
    }

    #[test]
    fn a_heading_that_is_not_there_goes_in_its_place() {
        let files = [
            ("a.md", "Security: go\n\n- s\n"),
            ("b.md", "Changed: go\n\n- *Breaking*: b\n"),
            ("c.md", "Added: go\n\n- a\n"),
        ];
        let all = "### Added\n\n- a\n\n### Changed\n\n- *Breaking*: b\n\n";
        let end = "## [1.0.0] - 2027-01-02\n\n- old\n";
        for (before, middle) in [
            ("### Fixed\n\n- f\n\n", "### Fixed\n\n- f\n\n"),
            ("", ""),
            // One with nothing under it.
            ("### Changed\n\n", ""),
        ] {
            assert_eq!(
                gathered_in(&format!("## [Unreleased]\n\n{before}{end}"), &files),
                format!("## [Unreleased]\n\n{all}{middle}### Security\n\n- s\n\n{end}")
            );
        }
        // Never released: the links at the end are not of the section.
        assert_eq!(
            gathered_in("## [Unreleased]\n[Unreleased]: https://h\n", &files[2..]),
            "## [Unreleased]\n\n### Added\n\n- a\n\n[Unreleased]: https://h\n"
        );
        assert!(gathered("# C\n", GO, &[parse("a.md", files[0].1).unwrap()]).is_err());
    }

    #[test]
    fn what_is_wrong_in_a_file_is_said() {
        for (name, text, expected) in [
            ("12.md", "Added: go\n\n- a\n", "its name"),
            ("A.md", "Added: go\n\n- a\n", "its name"),
            ("a.txt", "Added: go\n\n- a\n", "its name"),
            ("a.md", "", "the first line"),
            ("a.md", "- a\n", "the first line"),
            ("a.md", "added: go\n\n- a\n", "`added` is not a heading"),
            ("a.md", "Added: golang\n\n- a\n", "no package `golang`"),
            ("a.md", "Added: go,\n\n- a\n", "no package ``"),
            ("a.md", "Added: go, go\n\n- a\n", "twice"),
            ("a.md", "Added: go\n", "`- `"),
            ("a.md", "Added: go\n\na\n", "`- `"),
            ("a.md", "Added: go\n\n- a\nb\n", "two spaces"),
            (
                "a.md",
                "Added: go\n\n- a\n\nFixed: go\n\n- b\n",
                "two spaces",
            ),
        ] {
            let error = parse(name, text).err().unwrap();
            assert!(error.contains(expected), "{name} {text:?}: {error}");
        }
    }

    /// As the text of a release that is only tried reads them, with `git show`.
    #[test]
    fn the_changes_of_a_revision_are_read() {
        let text = "## [Unreleased]\n";
        let show = |file: &str| match file {
            CHANGES => Some("tree HEAD:docs/changes\n\na.md\nb.md\n".to_string()),
            "docs/changes/a.md" => Some("Added: go\n\n- a\n".to_string()),
            "docs/changes/b.md" => Some("Added: node\n\n- b\n".to_string()),
            _ => None,
        };
        let expected = "## [Unreleased]\n\n### Added\n\n- a\n";
        assert_eq!(gathered_at(text, GO, show).as_deref(), Some(expected));
        assert_eq!(gathered_at(text, GO, |_| None).as_deref(), Some(text));
    }

    /// The whole of `gather`, and that a link is refused before.
    #[test]
    fn the_files_are_gathered_and_deleted() {
        let dir = std::env::temp_dir().join(format!("xtask-gather-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let write = |file: &str, text: &str| {
            fs::create_dir_all(dir.join(file).parent().unwrap()).unwrap();
            fs::write(dir.join(file), text).unwrap();
        };
        let read = |file: &str| fs::read_to_string(dir.join(file)).unwrap();
        let (node, empty) = ("bindings/node/CHANGELOG.md", "## [Unreleased]\n");
        write(GO, empty);
        write(node, empty);
        write("docs/go.md", "");
        let link = |target: &str| format!("Added: go, node\n\n- [a]({target}), [b](https://h/x)\n");
        for wrong in [
            "../go.md",
            "docs/go.md",
            "#a",
            "../../docs/none.md",
            "../../../go.md",
            "../../docs/changes/a.md",
        ] {
            write("docs/changes/a.md", &link(wrong));
            let error = gather(&dir).unwrap_err();
            assert!(error.contains(&format!("the link `{wrong}`")), "{error}");
        }
        assert_eq!(read(GO), empty);
        write("docs/changes/a.md", &link("../../docs/go.md#x"));
        gather(&dir).unwrap();
        let expected =
            "## [Unreleased]\n\n### Added\n\n- [a](../../docs/go.md#x), [b](https://h/x)\n";
        assert_eq!((read(GO), read(node)), (expected.into(), expected.into()));
        assert!(!dir.join("docs/changes/a.md").exists());
        gather(&dir).unwrap();
        assert_eq!(read(GO), expected);
        fs::remove_dir_all(dir).unwrap();
    }

    /// The premise of `CHANGES`: a link means the same in all of them.
    #[test]
    fn every_changelog_is_as_deep_as_the_changes() {
        for package in &release::PACKAGES {
            assert_eq!(package.changelog.matches('/').count(), 2);
        }
    }

    /// Whoever opens a changelog reads where a change is written.
    #[test]
    fn every_changelog_says_where_a_change_is_written() {
        const SAYS: &str = "\n\nEach change is written in a file of its own in `docs/changes`, in the \
             same commit,\nand a release gathers those files here, under its version and its \
             date\n([docs/releases.md](../../docs/releases.md#writing-down-a-change)).\n\n";
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for package in &release::PACKAGES {
            let text = fs::read_to_string(root.join(package.changelog)).unwrap();
            let (introduction, _) = text.split_once("## [Unreleased]").unwrap();
            assert!(introduction.contains(SAYS), "{}", package.changelog);
        }
    }
}
