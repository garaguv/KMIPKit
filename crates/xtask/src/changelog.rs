//! `cargo xtask changelog --since REV`: every package whose shipped code
//! changed since `REV` has a line more in its changelog.
//!
//! A change to a package adds a line under *Unreleased* in the same commit
//! (each `CHANGELOG.md` says so). This finds the packages whose code changed
//! between `REV` and the working tree and fails for each whose changelog has
//! no line added. Tests, examples and documentation are not shipped code. A
//! commit in the range with a line `Changelog: none` in its message says that
//! its change needs no line (a comment, a rename nobody can see): the files
//! only such commits touched are left out, and the rest is still checked.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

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

/// The packages whose code changed and whose changelog has no line added,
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

pub fn run(root: &Path, arguments: &[String]) -> Result<(), String> {
    let [flag, since] = arguments else {
        return Err("usage: cargo xtask changelog --since REV".into());
    };
    if flag != "--since" {
        return Err("usage: cargo xtask changelog --since REV".into());
    }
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
    let missing = missing(&changed, &added);
    if missing.is_empty() {
        println!("changelog: ok (every package whose code changed since {since} says so)");
        return Ok(());
    }
    Err(format!(
        "the code of these packages changed since {since}, and their changelogs have no line added: {}. \
         Add a line under Unreleased, or `Changelog: none` in the commit message if the \
         change needs none.",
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
            "verifications/rust/src/main.rs",
        ]);
        assert!(missing(&changed, &changed).is_empty());
    }

    /// A commit that needs no line says it for itself, and a changelog that
    /// only lost lines says nothing.
    #[test]
    fn each_commit_is_exempt_on_its_own() {
        let dir = std::env::temp_dir().join(format!("xtask-changelog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        git(&dir, &["init", "-q"]).unwrap();
        let commit = |file: &str, text: &str, message: &str| {
            let path = dir.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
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
        std::fs::remove_dir_all(dir).unwrap();
    }
}
