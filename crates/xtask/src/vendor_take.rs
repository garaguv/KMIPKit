//! `cargo xtask vendor check [FILE...]`: all that is wrong in the files of
//! `vendors/`, or in those files, as `kmipkit vendor check` says it.
//!
//! `cargo xtask vendor take NUMBER`: from the pull request of a vendor, which
//! has its `vendor.yaml` and nothing else, the branch that can be merged: the
//! vendor's commits as they are, and the code, the pages and the changes that
//! come from the file, in a commit of the maintainer (docs/vendors.md, "For the
//! maintainer"). The pull request is data: nothing of it is run, and one with
//! anything but that file is refused before a branch is made. Nothing is pushed.

use std::fs;
use std::path::Path;

use crate::changelog::{self, git};
use crate::codegen::Spec;
use crate::release::PACKAGES;
use crate::vendors;

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    match args {
        [what, files @ ..] if what == "check" => check(root, files),
        [what, number] if what == "take" && number.parse::<u32>().is_ok() => {
            take(root, number, |root| crate::generate(root, false))
        }
        _ => Err("usage: cargo xtask vendor check [FILE...] | take PULL-REQUEST-NUMBER".into()),
    }
}

fn check(root: &Path, files: &[String]) -> Result<(), String> {
    let spec = Spec::load(&root.join("spec"))?;
    if files.is_empty() {
        let names = vendors::names(root, &spec)?;
        println!("vendors/: {} valid ({})", names.len(), list(&names));
        return Ok(());
    }
    let known = vendors::names(root, &spec).unwrap_or_default();
    let mut problems = Vec::new();
    for file in files {
        let read = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"));
        match read.and_then(|text| vendors::checked(file, &text, &spec, &known)) {
            Ok(_) => println!("{file}: valid"),
            Err(problem) => problems.push(problem),
        }
    }
    match problems.is_empty() {
        true => Ok(()),
        false => Err(format!("\n{}", problems.join("\n"))),
    }
}

fn list(names: &[(String, String)]) -> String {
    let products: Vec<&str> = names.iter().map(|(_, product)| product.as_str()).collect();
    products.join(", ")
}

/// The file of a pull request, and its commits, the oldest first.
#[derive(Debug, PartialEq, Eq)]
struct Sent {
    path: String,
    commits: Vec<String>,
}

/// What `head` has that `base` does not: one `vendors/<short name>/vendor.yaml`
/// in every commit, and each commit signed off by its author.
fn sent(root: &Path, base: &str, head: &str) -> Result<Sent, String> {
    let range = format!("{base}..{head}");
    // The modes, of before and of now, and the file: a link is not a file.
    let diff = git(root, &["diff", "--raw", "--no-renames", base, head])?;
    let mut paths = Vec::new();
    for line in diff.lines() {
        let (modes, path) = line.split_once('\t').unwrap_or((line, ""));
        let kind = modes.split(' ').nth(1).unwrap_or_default();
        paths.push(match is_vendor_file(path) && kind == "100644" {
            true => Ok(path.to_string()),
            false => Err(path.to_string()),
        });
    }
    let path = match paths.as_slice() {
        [Ok(path)] => path.clone(),
        [] => return Err("the pull request changes nothing".into()),
        paths => {
            let other = paths.iter().filter_map(|path| path.as_ref().err());
            let other: Vec<&str> = other.map(String::as_str).collect();
            return Err(format!(
                "the pull request has to have one file, vendors/<short name>/vendor.yaml, and \
                 nothing else. It has {}{}",
                paths.len(),
                match other.is_empty() {
                    true => String::new(),
                    false => format!("; these are not for it: {}", other.join(", ")),
                }
            ));
        }
    };
    let commits = git(root, &["rev-list", "--reverse", "--no-merges", &range])?;
    let commits: Vec<String> = commits.lines().map(str::to_string).collect();
    if commits.is_empty() {
        return Err("only a merge has the file: ask for one commit with the file alone".into());
    }
    for commit in &commits {
        let show = |format: &str| {
            let format = format!("--format={format}");
            git(root, &["show", "-s", &format, commit]).map(|text| text.trim().to_string())
        };
        let title = show("%h %s")?;
        let names = ["show", "--no-renames", "--name-only", "--format=", commit];
        // What a commit adds and a later one takes away is in neither tree.
        if let Some(other) = git(root, &names)?.lines().find(|name| *name != path) {
            return Err(format!(
                "the commit {title} touches {other}: ask for one commit with the file alone"
            ));
        }
        let author = show("%ae")?;
        let signed = show("%(trailers:key=Signed-off-by,valueonly)")?;
        let address = format!("<{}>", author.to_ascii_lowercase());
        if author.is_empty() || !signed.to_ascii_lowercase().contains(&address) {
            let name = show("%an")?;
            return Err(format!(
                "the commit {title} has not the sign-off of its author, and nobody can write it for \
                 them. Ask the author for it, as the last line of the message of the commit:\n\n  \
                 Signed-off-by: {name} <{author}>\n\nWith git, `git commit --amend -s` and `git push \
                 --force-with-lease` (CONTRIBUTING.md, \"Signing off commits\")."
            ));
        }
    }
    Ok(Sent { path, commits })
}

fn is_vendor_file(path: &str) -> bool {
    let short_name = path
        .strip_prefix("vendors/")
        .and_then(|rest| rest.strip_suffix("/vendor.yaml"));
    short_name.is_some_and(|name| vendors::format::Form::ShortName.accepts(name))
}

fn take(
    root: &Path,
    number: &str,
    generate: impl Fn(&Path) -> Result<(), String>,
) -> Result<(), String> {
    if !git(root, &["status", "--porcelain"])?.is_empty() {
        return Err("there are changes here: begin from a clean `main`".into());
    }
    git(root, &["fetch", "--quiet", "origin", "main"])?;
    let main = git(root, &["rev-parse", "FETCH_HEAD"])?.trim().to_string();
    if git(root, &["rev-parse", "HEAD"])?.trim() != main {
        return Err(
            "this is not the `main` of GitHub, whose generator has to make the code: \
             `git switch main && git pull`"
                .into(),
        );
    }
    let pull = format!("refs/pull/{number}/head");
    git(root, &["fetch", "--quiet", "origin", &pull])?;
    let head = git(root, &["rev-parse", "FETCH_HEAD"])?.trim().to_string();
    let base = git(root, &["merge-base", &main, &head])?.trim().to_string();
    let sent = sent(root, &base, &head)?;

    let spec = Spec::load(&root.join("spec"))?;
    let text = git(root, &["show", &format!("{head}:{}", sent.path)])?;
    let file = vendors::checked(&sent.path, &text, &spec, &vendors::names(root, &spec)?)?;
    let (short_name, product) = (&file.short_name, &file.product);
    if short_name == "acme" {
        return Err("the file has the names of the example: product, short_name".into());
    }
    if sent.path != format!("vendors/{short_name}/vendor.yaml") {
        return Err(format!(
            "the file of {product} goes in vendors/{short_name}/vendor.yaml, as its short name, \
             and is in {}",
            sent.path
        ));
    }

    let branch = format!("feature/vendor-{}", short_name.replace('_', "-"));
    git(root, &["switch", "--quiet", "--create", &branch])?;
    let mut pick = vec!["cherry-pick"];
    pick.extend(sent.commits.iter().map(String::as_str));
    let picked = git(root, &pick);
    // What a merge of the vendor's changed is in the file that was checked, and
    // not in the commits.
    let made = picked.and_then(|_| git(root, &["show", &format!("HEAD:{}", sent.path)]));
    if made.as_ref() != Ok(&text) {
        // One that stopped is left half done; there is none if they all went in.
        let _ = git(root, &["cherry-pick", "--abort"]);
        git(root, &["switch", "--quiet", "-"])?;
        git(root, &["branch", "--quiet", "-D", &branch])?;
        return Err(format!(
            "the commits of the pull request, on `main`, do not make the {} it ends with: ask for one \
             commit with the file, on the `main` of now",
            sent.path
        ));
    }
    generate(root)?;
    git(root, &["add", "--all"])?;
    let changed = git(root, &["diff", "--cached", "--name-only", "--no-renames"])?;
    let changed: Vec<String> = changed.lines().map(str::to_string).collect();
    let missing = changelog::missing(&changed, &[]);
    let (editors, languages): (Vec<_>, Vec<_>) = PACKAGES
        .iter()
        .filter(|package| missing.contains(&package.changelog))
        .map(|package| package.name)
        .partition(|name| ["vscode", "jetbrains"].contains(name));
    let words = short_name.replace('_', "-");
    for (name, packages, line) in [
        (
            format!("vendor-{words}.md"),
            languages,
            format!("The tags, values and vendor attributes of {product}."),
        ),
        (
            format!("vendor-{words}-editors.md"),
            editors,
            format!("A server profile can name {product} as its vendor."),
        ),
    ] {
        if packages.is_empty() {
            continue;
        }
        let folder = root.join(changelog::CHANGES);
        let text = format!("Added: {}\n\n- {line}\n", packages.join(", "));
        fs::create_dir_all(&folder)
            .and_then(|()| fs::write(folder.join(&name), text))
            .map_err(|e| format!("{}/{name}: {e}", changelog::CHANGES))?;
    }
    git(root, &["add", "--all"])?;
    let message = format!(
        "The code of {product} in the eight languages\n\nMade by `cargo xtask vendor take {number}` \
         from {}.\n\nCloses #{number}",
        sent.path
    );
    git(root, &["commit", "--quiet", "--signoff", "-m", &message])?;
    println!(
        "{branch}: {} commit(s) of the vendor, and the code of {product}. Look at it, and then:\n\n  \
         git push -u origin {branch}\n  \
         gh pr create --base main --title \"Vendors: {product}\" --body \"Closes #{number}\"",
        sent.commits.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vendor_format::MINIMAL;

    /// The files of a pull request, the message of its commits, and what is said of it.
    type Case<'a> = (&'a [(&'a str, &'a str)], &'a str, &'a [&'a str]);

    /// A repository with a `main` and the pull requests of `origin`, which is
    /// itself.
    struct Repository(std::path::PathBuf);

    impl Repository {
        fn new() -> Repository {
            let dir = std::env::temp_dir().join(format!("xtask-take-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            let repository = Repository(dir);
            repository.git(&["init", "-q", "-b", "main"]);
            for (key, value) in [
                ("user.name", "The Maintainer"),
                ("user.email", "maintainer@localhost"),
                ("commit.gpgSign", "false"),
                ("core.hooksPath", "no-hooks"),
            ] {
                repository.git(&["config", key, value]);
            }
            repository.git(&["remote", "add", "origin", "."]);
            // The specification.
            let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
            for version in ["2.0", "2.1", "3.0"] {
                for table in ["tags.csv", "enumerations.csv", "masks.csv"] {
                    let name = format!("{version}/{table}");
                    let text = fs::read_to_string(source.join(&name)).unwrap();
                    repository.write(&format!("spec/{name}"), &text);
                }
            }
            for table in [
                "corrections.csv",
                "pkcs11-functions.csv",
                "pkcs11-return-codes.csv",
            ] {
                let text = fs::read_to_string(source.join(table)).unwrap();
                repository.write(&format!("spec/{table}"), &text);
            }
            repository.write("vendors/README.md", "The format.\n");
            repository.git(&["add", "."]);
            repository.git(&["commit", "-q", "-m", "First"]);
            repository
        }

        fn git(&self, arguments: &[&str]) -> String {
            git(&self.0, arguments).unwrap()
        }

        fn write(&self, file: &str, text: &str) {
            let path = self.0.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        /// A pull request with these files in a commit each, by the vendor.
        fn pull(&self, number: &str, files: &[(&str, &str)], message: &str) {
            self.git(&["switch", "-q", "--detach", "main"]);
            for (file, text) in files {
                self.write(file, text);
                self.git(&["add", "."]);
                let author = "--author=A Vendor <vendor@localhost>";
                self.git(&["commit", "-q", author, "-m", message]);
            }
            self.git(&["update-ref", &format!("refs/pull/{number}/head"), "HEAD"]);
            self.git(&["switch", "-q", "main"]);
        }

        fn take(&self, number: &str) -> Result<(), String> {
            take(&self.0, number, |root| {
                fs::create_dir_all(root.join("crates/kmipkit/src")).unwrap();
                fs::write(root.join("crates/kmipkit/src/acme.rs"), "// Code\n").unwrap();
                Ok(())
            })
        }
    }

    impl Drop for Repository {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The vendor's commit is kept with its author and its sign-off, and the
    /// code goes on top with those of the maintainer; anything else is refused
    /// before there is a branch.
    #[test]
    fn the_file_of_a_pull_request_becomes_a_branch() {
        let repository = Repository::new();
        let signed = "Vendors: Acme KMS\n\nSigned-off-by: A Vendor <Vendor@localhost>";
        let file = "vendors/acme_kms/vendor.yaml";
        let good = [(file, MINIMAL)];
        let wrong = MINIMAL.replace("54A001", "420001");
        let refused: [Case<'_>; 8] = [
            (
                &good,
                "Vendors: Acme KMS",
                &["Signed-off-by: A Vendor <vendor@localhost>"],
            ),
            (
                &good,
                "Vendors: Acme KMS\n\nSigned-off-by: Somebody <else@localhost>",
                &["has not the sign-off of its author"],
            ),
            (
                &[(file, wrong.as_str())],
                signed,
                &["line 5", "540000 to 54FFFF"],
            ),
            (
                &[("vendors/acme/vendor.yaml", MINIMAL)],
                signed,
                &["vendors/acme_kms/vendor.yaml"],
            ),
            (
                &[
                    (file, MINIMAL),
                    ("crates/xtask/src/main.rs", "fn main() {}"),
                ],
                signed,
                &["nothing else", "crates/xtask/src/main.rs"],
            ),
            (
                &[("build.rs", "fn main() {}")],
                signed,
                &["nothing else", "build.rs"],
            ),
            (
                &[(file, MINIMAL), ("vendors/b/vendor.yaml", MINIMAL)],
                signed,
                &["It has 2"],
            ),
            // A file that comes and goes.
            (
                &[(file, MINIMAL), ("a.txt", "a"), ("a.txt", "")],
                signed,
                &["nothing else", "a.txt"],
            ),
        ];
        for (index, (files, message, expected)) in refused.into_iter().enumerate() {
            let number = (index + 1).to_string();
            repository.pull(&number, files, message);
            let error = repository.take(&number).unwrap_err();
            for text in expected {
                assert!(error.contains(text), "{number}: {text:?} is not in {error}");
            }
            assert_eq!(repository.git(&["branch", "--show-current"]).trim(), "main");
        }
        // One that comes in a commit and goes in the next is in no tree.
        repository.git(&["switch", "-q", "--detach", "refs/pull/6/head"]);
        repository.git(&["rm", "-q", "build.rs"]);
        repository.write(file, MINIMAL);
        repository.git(&["add", "."]);
        repository.git(&["commit", "-q", "-m", signed]);
        repository.git(&["update-ref", "refs/pull/9/head", "HEAD"]);
        repository.git(&["switch", "-q", "main"]);
        let error = repository.take("9").unwrap_err();
        assert!(error.contains("touches build.rs"), "{error}");

        // A merge of `main` that changes the file: no commit but the merge has it.
        repository.pull("11", &good, signed);
        repository.write("main.txt", "main\n");
        repository.git(&["add", "."]);
        repository.git(&["commit", "-q", "-m", "Meanwhile"]);
        repository.git(&["switch", "-q", "--detach", "refs/pull/11/head"]);
        repository.git(&["merge", "-q", "--no-commit", "--no-ff", "main"]);
        repository.write(file, &MINIMAL.replace("54A001", "54A002"));
        repository.git(&["add", "."]);
        repository.git(&["commit", "-q", "-m", signed]);
        repository.git(&["update-ref", "refs/pull/11/head", "HEAD"]);
        repository.git(&["switch", "-q", "main"]);
        let error = repository.take("11").unwrap_err();
        assert!(
            error.contains("do not make the vendors/acme_kms"),
            "{error}"
        );
        assert_eq!(repository.git(&["branch", "--show-current"]).trim(), "main");
        assert_eq!(repository.git(&["branch", "--list", "feature/*"]), "");

        let own = "Vendors: Acme KMS\n\nSigned-off-by: The Maintainer <maintainer@localhost>";
        // A file that goes, and comes back in a merge: the commits leave none.
        repository.git(&["switch", "-q", "--detach", "main~1"]);
        repository.write(file, MINIMAL);
        repository.git(&["add", "."]);
        repository.git(&["commit", "-q", "-m", own]);
        repository.git(&["rm", "-q", file]);
        repository.git(&["commit", "-q", "-m", own]);
        let bring_back = |number: &str| {
            repository.git(&["merge", "-q", "--no-commit", "--no-ff", "main"]);
            repository.write(file, MINIMAL);
            repository.git(&["add", "."]);
            repository.git(&["commit", "-q", "-m", own]);
            repository.git(&["update-ref", &format!("refs/pull/{number}/head"), "HEAD"]);
            repository.git(&["switch", "-q", "main"]);
        };
        bring_back("12");
        // One that only a merge has.
        repository.git(&["switch", "-q", "--detach", "main~1"]);
        bring_back("13");
        // A commit that has nothing to add stops the cherry-pick.
        repository.git(&["switch", "-q", "--detach", "main"]);
        repository.write(file, MINIMAL);
        repository.git(&["add", "."]);
        repository.git(&["commit", "-q", "-m", own]);
        repository.git(&["commit", "-q", "--allow-empty", "-m", own]);
        repository.git(&["update-ref", "refs/pull/14/head", "HEAD"]);
        repository.git(&["switch", "-q", "main"]);
        for (number, says) in [
            ("12", "do not make"),
            ("13", "only a merge"),
            ("14", "do not make"),
        ] {
            let error = repository.take(number).unwrap_err();
            assert!(error.contains(says), "{number}: {error}");
            assert_eq!(repository.git(&["branch", "--show-current"]).trim(), "main");
            assert_eq!(repository.git(&["branch", "--list", "feature/*"]), "");
            assert_eq!(repository.git(&["status", "--porcelain"]), "");
        }

        repository.pull("10", &good, signed);
        // `main` goes on meanwhile.
        repository.write("other.txt", "other\n");
        assert!(repository.take("10").unwrap_err().contains("clean"));
        repository.git(&["add", "."]);
        repository.git(&["commit", "-q", "-m", "Another"]);
        repository.take("10").unwrap();
        let log = repository.git(&[
            "log",
            "--format=%an|%s|%(trailers:valueonly,separator=;)",
            "-2",
        ]);
        assert_eq!(
            log.trim(),
            "The Maintainer|The code of Acme KMS in the eight languages|The Maintainer \
             <maintainer@localhost>\nA Vendor|Vendors: Acme KMS|A Vendor <Vendor@localhost>"
        );
        assert_eq!(
            repository.git(&["branch", "--show-current"]).trim(),
            "feature/vendor-acme-kms"
        );
        assert_eq!(repository.git(&["status", "--porcelain"]), "");
        let change = fs::read_to_string(repository.0.join("docs/changes/vendor-acme-kms.md"));
        assert_eq!(
            change.unwrap(),
            "Added: rust\n\n- The tags, values and vendor attributes of Acme KMS.\n"
        );
    }
}
