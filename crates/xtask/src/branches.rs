//! The branch model of the repository (`docs/branching.md`; decisions 0026
//! and 0027): what a branch is by its name, the names a pull request may
//! come from, and the branches each may go into. Written once, here:
//!
//! - `branches check --head <branch> --base <branch>`: the check
//!   `branch names` of `.github/workflows/branches.yml`, on every pull
//!   request, and the same command in a clone. A `hotfix/` branch fixes a
//!   published version, so the check reads the tags of the clone
//!   (`git tag --list`).
//! - `branches rules`: the rules, as the check prints them when it fails.
//! - `release branch <name>` (`release.rs`) reads a `release/` or
//!   `hotfix/` name with [`parse`].

use std::path::Path;
use std::process::Command;

use crate::release::{self, PACKAGES};

/// What the name of a branch a pull request may come from starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prefix {
    /// `release/<name>`: stabilising a release.
    Release,
    /// `hotfix/<package>-X.Y.Z`: fixing a published version.
    Hotfix,
    /// `fix/<name>`: a fix.
    Fix,
    /// `feature/<name>`: new functionality.
    Feature,
    /// `chore/<name>`: CI, dependencies, maintenance, tooling.
    Chore,
    /// `doc/<name>`: documentation.
    Doc,
    /// `dependabot/<name>`: Dependabot's own branches.
    Dependabot,
}

impl Prefix {
    /// Every prefix, in the order the rules list them.
    pub const ALL: [Prefix; 7] = [
        Prefix::Release,
        Prefix::Hotfix,
        Prefix::Fix,
        Prefix::Feature,
        Prefix::Chore,
        Prefix::Doc,
        Prefix::Dependabot,
    ];

    /// The prefix itself, with its slash.
    pub fn text(self) -> &'static str {
        match self {
            Prefix::Release => "release/",
            Prefix::Hotfix => "hotfix/",
            Prefix::Fix => "fix/",
            Prefix::Feature => "feature/",
            Prefix::Chore => "chore/",
            Prefix::Doc => "doc/",
            Prefix::Dependabot => "dependabot/",
        }
    }

    /// The whole name, as the rules write it.
    fn form(self) -> String {
        match self {
            Prefix::Hotfix => "hotfix/<package>-X.Y.Z".to_string(),
            other => format!("{}<name>", other.text()),
        }
    }

    /// What a branch of this prefix is for.
    fn purpose(self) -> &'static str {
        match self {
            Prefix::Release => {
                "stabilising a release: release/<package>-X.Y.Z releases that package at \
                 that version; any other name, every package whose version is bumped on it"
            }
            Prefix::Hotfix => {
                "fixing a published version: Z above 0, and a tag of <package> X.Y.W, W below Z, \
                 exists"
            }
            Prefix::Fix => "a fix",
            Prefix::Feature => "new functionality",
            Prefix::Chore => "CI, dependencies, maintenance, tooling",
            Prefix::Doc => "documentation",
            Prefix::Dependabot => "Dependabot's own branches",
        }
    }

    /// Whether a pull request from a branch of this prefix may go into a
    /// branch of `target`.
    pub fn may_go_into(self, target: Target) -> bool {
        match target {
            Target::Main => true,
            // A release branch is a freeze: it takes only what the release
            // needs to ship well (fixes, documentation, the release's own
            // preparation and CI, security updates). A feature that comes
            // late goes into main, for the next version.
            Target::Release => matches!(
                self,
                Prefix::Fix | Prefix::Chore | Prefix::Doc | Prefix::Dependabot
            ),
            Target::Hotfix => matches!(self, Prefix::Fix | Prefix::Dependabot),
        }
    }
}

/// The branches a pull request into which is checked. Into any other
/// branch (a `fix/` or `feature/` branch, say) nothing is checked: those
/// are working branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// `main`.
    Main,
    /// `release/...`.
    Release,
    /// `hotfix/...`.
    Hotfix,
}

impl Target {
    /// Every target, in the order the rules list them.
    pub const ALL: [Target; 3] = [Target::Main, Target::Release, Target::Hotfix];

    fn of(base: &str) -> Option<Target> {
        if base == "main" {
            Some(Target::Main)
        } else if base.starts_with(Prefix::Release.text()) {
            Some(Target::Release)
        } else if base.starts_with(Prefix::Hotfix.text()) {
            Some(Target::Hotfix)
        } else {
            None
        }
    }

    fn text(self) -> &'static str {
        match self {
            Target::Main => "main",
            Target::Release => "release/...",
            Target::Hotfix => "hotfix/...",
        }
    }
}

/// What a branch is, by its name.
#[derive(Debug, PartialEq, Eq)]
pub enum Branch {
    /// `main`.
    Main,
    /// `release/<package>-X.Y.Z`: the release of one package.
    PackageRelease {
        package: &'static str,
        version: String,
    },
    /// `release/<any other name>`: a release of every package whose
    /// version is bumped on it, as from `main`.
    Coordinated,
    /// `hotfix/<package>-X.Y.Z`, Z above 0.
    Hotfix {
        package: &'static str,
        version: String,
    },
    /// `fix/`, `feature/`, `chore/`, `doc/` or `dependabot/`, and a name.
    Work(Prefix),
    /// Any other name.
    Other,
}

impl Branch {
    /// The prefix of a branch a pull request may come from.
    pub fn prefix(&self) -> Option<Prefix> {
        match self {
            Branch::PackageRelease { .. } | Branch::Coordinated => Some(Prefix::Release),
            Branch::Hotfix { .. } => Some(Prefix::Hotfix),
            Branch::Work(prefix) => Some(*prefix),
            Branch::Main | Branch::Other => None,
        }
    }
}

fn strip(name: &str) -> &str {
    name.strip_prefix("refs/heads/").unwrap_or(name)
}

/// `<package>-X.Y.Z`, the package one of [`PACKAGES`].
fn package_version(rest: &str) -> Option<(&'static str, String)> {
    let (package, version) = rest.rsplit_once('-')?;
    let package = PACKAGES.iter().find(|p| p.name == package)?;
    release::is_version(version).then(|| (package.name, version.to_string()))
}

/// What a branch's name says. An error for a name under `release/` or
/// `hotfix/` that is not of their form (those branches make releases),
/// and for a prefix with nothing after it.
pub fn parse(name: &str) -> Result<Branch, String> {
    let name = strip(name);
    if name == "main" {
        return Ok(Branch::Main);
    }
    let Some((prefix, rest)) = Prefix::ALL
        .iter()
        .find_map(|prefix| Some((*prefix, name.strip_prefix(prefix.text())?)))
    else {
        return Ok(Branch::Other);
    };
    if rest.is_empty() {
        return Err(format!(
            "`{name}`: a name follows `{}` ({})",
            prefix.text(),
            prefix.form()
        ));
    }
    let packages = PACKAGES.map(|package| package.name).join(", ");
    match prefix {
        Prefix::Release => {
            if let Some((package, version)) = package_version(rest) {
                return Ok(Branch::PackageRelease { package, version });
            }
            // A name that starts like a package's release and is not one is
            // taken for a mistake, not for a release of every package.
            // The longest: `go-agility-1.0` is of `go-agility`, not of `go`.
            let starts = |package: &&release::Package| {
                rest.strip_prefix(package.name)
                    .is_some_and(|after| after.is_empty() || after.starts_with('-'))
            };
            if let Some(package) = PACKAGES
                .iter()
                .filter(starts)
                .max_by_key(|package| package.name.len())
            {
                return Err(format!(
                    "`{name}`: the release of one package is `release/{0}-X.Y.Z`, the version \
                     as three numbers (`release/{0}-0.2.0`); a release of several packages takes \
                     a name that does not start with a package's (`release/kmip-3.1`)",
                    package.name
                ));
            }
            Ok(Branch::Coordinated)
        }
        Prefix::Hotfix => {
            let (package, version) = package_version(rest).ok_or_else(|| {
                format!(
                    "`{name}`: a hotfix branch is `hotfix/<package>-X.Y.Z`, the package one of \
                     {packages} and X.Y.Z the version it releases (`hotfix/c-0.1.1`)"
                )
            })?;
            if release::numbers(&version).is_some_and(|(_, _, patch)| patch == 0) {
                return Err(format!(
                    "`{name}`: a hotfix is a PATCH, X.Y.Z with Z above 0; a new MINOR or MAJOR \
                     is stabilised on a `release/` branch"
                ));
            }
            Ok(Branch::Hotfix { package, version })
        }
        work => Ok(Branch::Work(work)),
    }
}

/// A hotfix fixes a published version: a tag of the package for X.Y.W, W
/// below Z, exists.
fn check_published(
    name: &str,
    package: &'static str,
    version: &str,
    tags: &[String],
) -> Result<(), String> {
    let package = PACKAGES
        .iter()
        .find(|p| p.name == package)
        .expect("parse returns a name of PACKAGES");
    let (major, minor, patch) = release::numbers(version).expect("parse checked the version");
    let published = tags
        .iter()
        .filter_map(|tag| tag.strip_prefix(package.tag_prefix))
        .filter(|version| release::is_version(version))
        .filter_map(release::numbers)
        .any(|(x, y, w)| x == major && y == minor && w < patch);
    if published {
        return Ok(());
    }
    Err(format!(
        "`{name}`: a hotfix fixes a published version, and no tag {prefix}{major}.{minor}.W \
         with W below {patch} exists. In a clone, fetch the tags first (`git fetch --tags`). \
         What is not released yet is fixed on a `fix/` branch, into `main` or a `release/` \
         branch",
        prefix = package.tag_prefix
    ))
}

/// The rules, as the check prints them when it fails.
pub fn rules() -> String {
    let mut text = String::from("A pull request comes from a branch named\n");
    for prefix in Prefix::ALL {
        text.push_str(&format!("  {:<24} {}\n", prefix.form(), prefix.purpose()));
    }
    text.push_str("and goes into\n");
    for target in Target::ALL {
        let from: Vec<&str> = Prefix::ALL
            .iter()
            .filter(|prefix| prefix.may_go_into(target))
            .map(|prefix| prefix.text())
            .collect();
        text.push_str(&format!(
            "  {:<24} from {}\n",
            target.text(),
            from.join(", ")
        ));
    }
    text.push_str(&format!(
        "  {:<24} from anything: not checked (working branches)\n\
         <package> is one of {}. A pull request from another name is refused. A release/ \
         branch is a freeze: a feature goes into main, for the next version.\n\
         To rename a branch: `git branch -m <new name>`, `git push -u origin <new name>`, and \
         open a new pull request from it. docs/branching.md has the model.",
        "any other branch",
        PACKAGES.map(|package| package.name).join(", ")
    ));
    text
}

/// Whether a pull request from `head` into `base` is allowed, with `tags`
/// the tags of the repository. What is printed when it is.
pub fn check_pull_request(head: &str, base: &str, tags: &[String]) -> Result<String, String> {
    let (head, base) = (strip(head), strip(base));
    let refused = |why: String| format!("{why}\n\n{}", rules());
    let Some(target) = Target::of(base) else {
        return Ok(format!(
            "`{head}` into `{base}`: not checked, `{base}` is a working branch"
        ));
    };
    // The branch it goes into, if it is a release/ or hotfix/ one, is held
    // to its form too: one of another form was pushed past the rules.
    if let Branch::Hotfix { package, version } =
        parse(base).map_err(|e| refused(format!("into {e}")))?
    {
        check_published(base, package, &version, tags).map_err(refused)?;
    }
    let branch = parse(head).map_err(refused)?;
    let Some(prefix) = branch.prefix() else {
        return Err(refused(format!(
            "`{head}` into `{base}`: refused, `{head}` is not a name a pull request comes from"
        )));
    };
    if !prefix.may_go_into(target) {
        return Err(refused(format!(
            "`{head}` into `{base}`: refused, a `{}` branch does not go into `{}`",
            prefix.text(),
            target.text()
        )));
    }
    if let Branch::Hotfix { package, version } = &branch {
        check_published(head, package, version, tags).map_err(refused)?;
    }
    Ok(format!(
        "`{head}` into `{base}`: allowed ({})",
        prefix.purpose().split(':').next().unwrap_or_default()
    ))
}

/// The tags of the clone at `root`.
fn tags(root: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["tag", "--list"])
        .output()
        .map_err(|e| format!("git tag --list: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git tag --list: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect())
}

/// `cargo xtask branches ...`.
pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let usage = "usage: cargo xtask branches check --head <branch> --base <branch> | rules";
    match args.first().map(String::as_str) {
        Some("check") => {
            let (mut head, mut base) = (None, None);
            let mut rest = args[1..].iter();
            while let Some(flag) = rest.next() {
                let slot = match flag.as_str() {
                    "--head" => &mut head,
                    "--base" => &mut base,
                    _ => return Err(usage.to_string()),
                };
                *slot = Some(rest.next().ok_or(usage)?.as_str());
            }
            let (Some(head), Some(base)) = (head, base) else {
                return Err(usage.to_string());
            };
            println!("{}", check_pull_request(head, base, &tags(root)?)?);
            Ok(())
        }
        Some("rules") => {
            println!("{}", rules());
            Ok(())
        }
        _ => Err(usage.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(list: &[&str]) -> Vec<String> {
        list.iter().map(|tag| tag.to_string()).collect()
    }

    #[test]
    fn a_name_says_what_the_branch_is() {
        let release = |package, version: &str| Branch::PackageRelease {
            package,
            version: version.to_string(),
        };
        let hotfix = |package, version: &str| Branch::Hotfix {
            package,
            version: version.to_string(),
        };
        for (name, branch) in [
            ("main", Branch::Main),
            ("refs/heads/main", Branch::Main),
            ("release/rust-0.2.0", release("rust", "0.2.0")),
            ("refs/heads/release/go-1.10.0", release("go", "1.10.0")),
            ("release/kmip-3.1", Branch::Coordinated),
            ("release/2027-03", Branch::Coordinated),
            ("release/0.2.0", Branch::Coordinated),
            ("release/rustls", Branch::Coordinated),
            ("hotfix/python-1.4.2", hotfix("python", "1.4.2")),
            ("hotfix/c-0.1.1", hotfix("c", "0.1.1")),
            ("fix/a-crash-in-decode", Branch::Work(Prefix::Fix)),
            ("fix/rust-0.2.1", Branch::Work(Prefix::Fix)),
            ("feature/locate-by-digest", Branch::Work(Prefix::Feature)),
            ("chore/msrv-1.95", Branch::Work(Prefix::Chore)),
            ("doc/branching", Branch::Work(Prefix::Doc)),
            (
                "dependabot/cargo/cargo-1a2b3c",
                Branch::Work(Prefix::Dependabot),
            ),
            ("feat/x", Branch::Other),
            ("docs/x", Branch::Other),
            ("patch-1", Branch::Other),
            ("master", Branch::Other),
            ("releases/rust-0.2.0", Branch::Other),
            ("my-release/rust-0.2.0", Branch::Other),
        ] {
            assert_eq!(parse(name), Ok(branch), "{name}");
        }
    }

    #[test]
    fn a_release_or_hotfix_name_out_of_form_is_refused() {
        for (wrong, says) in [
            // Starts like the release of one package, and is not one.
            ("release/rust", "release/rust-X.Y.Z"),
            ("release/rust-0.2", "release/rust-X.Y.Z"),
            ("release/rust-v0.2.0", "release/rust-X.Y.Z"),
            ("release/go-live", "release/go-X.Y.Z"),
            ("hotfix/rust", "hotfix/<package>-X.Y.Z"),
            ("hotfix/ruby-1.0.1", "hotfix/<package>-X.Y.Z"),
            ("hotfix/java-01.0.1", "hotfix/<package>-X.Y.Z"),
            ("hotfix/bindings/go-0.1.1", "hotfix/<package>-X.Y.Z"),
            ("hotfix/urgent", "hotfix/<package>-X.Y.Z"),
            // A hotfix is a PATCH.
            ("hotfix/c-0.2.0", "a PATCH"),
            // A prefix alone.
            ("release/", "a name follows"),
            ("fix/", "a name follows"),
        ] {
            let error = parse(wrong).unwrap_err();
            assert!(error.contains(says), "{wrong}: {error}");
        }
    }

    #[test]
    fn the_pairs_allowed() {
        use Prefix as P;
        use Target as T;
        let allowed: Vec<(Prefix, Target)> = Prefix::ALL
            .iter()
            .flat_map(|prefix| Target::ALL.map(|target| (*prefix, target)))
            .filter(|(prefix, target)| prefix.may_go_into(*target))
            .collect();
        assert_eq!(
            allowed,
            [
                (P::Release, T::Main),
                (P::Hotfix, T::Main),
                (P::Fix, T::Main),
                (P::Fix, T::Release),
                (P::Fix, T::Hotfix),
                (P::Feature, T::Main),
                (P::Chore, T::Main),
                (P::Chore, T::Release),
                (P::Doc, T::Main),
                (P::Doc, T::Release),
                (P::Dependabot, T::Main),
                (P::Dependabot, T::Release),
                (P::Dependabot, T::Hotfix),
            ]
        );
    }

    /// The cases the check is simulated on: (head, base, tags, what it
    /// prints or, after `!`, part of its error).
    const CASES: &[(&str, &str, &[&str], &str)] = &[
        // Into main: every prefix.
        (
            "feature/locate-by-digest",
            "main",
            &[],
            "allowed (new functionality)",
        ),
        ("fix/a-crash", "main", &[], "allowed (a fix)"),
        ("chore/msrv", "main", &[], "allowed"),
        ("doc/branching", "main", &[], "allowed (documentation)"),
        ("dependabot/cargo/cargo-1a2b", "main", &[], "allowed"),
        (
            "release/rust-0.2.0",
            "main",
            &[],
            "allowed (stabilising a release)",
        ),
        ("release/kmip-3.1", "main", &[], "allowed"),
        (
            "hotfix/c-0.1.1",
            "main",
            &["c-v0.1.0"],
            "allowed (fixing a published version)",
        ),
        ("refs/heads/fix/x", "refs/heads/main", &[], "allowed"),
        // Names a pull request does not come from.
        ("patch-1", "main", &[], "!`patch-1` is not a name"),
        ("main", "main", &[], "!`main` is not a name"),
        ("feat/x", "main", &[], "!not a name"),
        ("docs/x", "main", &[], "!not a name"),
        ("release/rust-0.2", "main", &[], "!release/rust-X.Y.Z"),
        ("hotfix/urgent", "main", &[], "!hotfix/<package>-X.Y.Z"),
        // Into a release/ branch.
        ("fix/x", "release/rust-0.2.0", &[], "allowed"),
        (
            "feature/x",
            "release/kmip-3.1",
            &[],
            "!a `feature/` branch does not go into `release/...`",
        ),
        ("feature/x", "release/rust-0.2.0", &[], "!does not go into"),
        ("chore/x", "release/kmip-3.1", &[], "allowed"),
        ("doc/x", "release/rust-0.2.0", &[], "allowed"),
        ("dependabot/x", "release/rust-0.2.0", &[], "allowed"),
        (
            "release/rust-0.2.0",
            "release/kmip-3.1",
            &[],
            "!a `release/` branch does not go into `release/...`",
        ),
        (
            "hotfix/c-0.1.1",
            "release/kmip-3.1",
            &["c-v0.1.0"],
            "!does not go into",
        ),
        ("patch-1", "release/kmip-3.1", &[], "!not a name"),
        ("fix/x", "release/rust-0.2", &[], "!into `release/rust-0.2`"),
        // Into a hotfix/ branch.
        ("fix/x", "hotfix/c-0.1.1", &["c-v0.1.0"], "allowed"),
        ("dependabot/x", "hotfix/c-0.1.1", &["c-v0.1.0"], "allowed"),
        (
            "feature/x",
            "hotfix/c-0.1.1",
            &["c-v0.1.0"],
            "!a `feature/` branch does not go into `hotfix/...`",
        ),
        (
            "chore/x",
            "hotfix/c-0.1.1",
            &["c-v0.1.0"],
            "!does not go into",
        ),
        (
            "doc/x",
            "hotfix/c-0.1.1",
            &["c-v0.1.0"],
            "!does not go into",
        ),
        (
            "fix/x",
            "hotfix/c-0.1.1",
            &[],
            "!no tag c-v0.1.W with W below 1",
        ),
        // The hotfix rule: a tag of the same X.Y below Z.
        (
            "hotfix/c-0.1.3",
            "main",
            &["c-v0.1.0", "c-v0.1.2"],
            "allowed",
        ),
        ("hotfix/c-0.1.3", "main", &["c-v0.1.0"], "allowed"),
        ("hotfix/c-0.1.1", "main", &[], "!no tag c-v0.1.W"),
        (
            "hotfix/c-0.1.1",
            "main",
            &["rust-v0.1.0", "c-v0.2.0"],
            "!no tag c-v0.1.W",
        ),
        ("hotfix/c-0.1.1", "main", &["c-v0.1.1"], "!no tag c-v0.1.W"),
        (
            "hotfix/c-0.1.1",
            "main",
            &["c-v0.1.0-rc.1", "c-v00.1.0"],
            "!no tag c-v0.1.W",
        ),
        (
            "hotfix/go-0.1.1",
            "main",
            &["bindings/go/v0.1.0"],
            "allowed",
        ),
        (
            "hotfix/go-0.1.1",
            "main",
            &["go-v0.1.0"],
            "!no tag bindings/go/v0.1.W",
        ),
        ("hotfix/java-1.2.10", "main", &["java-v1.2.9"], "allowed"),
        ("hotfix/cpp-0.1.1", "main", &["cpp-v0.1.0"], "allowed"),
        (
            "hotfix/python-2.0.1",
            "main",
            &["python-v1.9.0"],
            "!no tag python-v2.0.W",
        ),
        ("hotfix/c-0.2.0", "main", &["c-v0.1.0"], "!a PATCH"),
        // Into a working branch: not checked.
        ("patch-1", "feature/x", &[], "not checked"),
        ("anything", "fix/x", &[], "not checked"),
        ("x", "master", &[], "not checked"),
    ];

    #[test]
    fn the_check_on_a_table_of_pull_requests() {
        for (head, base, list, expected) in CASES {
            let result = check_pull_request(head, base, &tags(list));
            match expected.strip_prefix('!') {
                Some(error) => {
                    let found = result.expect_err(&format!("{head} -> {base} {list:?}"));
                    assert!(found.contains(error), "{head} -> {base}: {found}");
                    // Every refusal says the rules.
                    assert!(found.ends_with(&rules()), "{head} -> {base}: {found}");
                }
                None => {
                    let found = result.unwrap_or_else(|e| panic!("{head} -> {base}: {e}"));
                    assert!(found.contains(expected), "{head} -> {base}: {found}");
                }
            }
        }
    }

    #[test]
    fn the_rules_list_every_name_and_target() {
        let text = rules();
        for prefix in Prefix::ALL {
            assert!(text.contains(&prefix.form()), "{}", prefix.text());
        }
        let all = "release/, hotfix/, fix/, feature/, chore/, doc/, dependabot/";
        assert!(text.contains(&format!("  {:<24} from {all}\n", "main")));
        assert!(text.contains(&format!(
            "  {:<24} from fix/, chore/, doc/, dependabot/\n",
            "release/..."
        )));
        assert!(text.contains(&format!("  {:<24} from fix/, dependabot/\n", "hotfix/...")));
        assert!(text.contains("rust, c, java, csharp, cpp, python, go, node, probe"));
    }
}
