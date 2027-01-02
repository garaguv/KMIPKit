//! What the release workflow (`.github/workflows/release.yml`) asks of the
//! repository, so that it is written once and tested: the version of each
//! published package, the tag it is released under, and the section of its
//! changelog that goes in the text of the release. `docs/releases.md` is
//! the process; `docs/decisions/0021-versions-and-releases.md` the reasons.
//!
//! - `release versions`: one line per package, `<package> <version> <tag>
//!   <ready|unreleased|ungathered>`: `ready` once the changelog has the dated
//!   section of the version, without which the workflow releases nothing, and
//!   `ungathered` if it has, and a change of the package still waits in
//!   `docs/changes` (`crate::changelog`).
//! - `release files ...` and `release plan ...`: the release of GitHub, its
//!   files, its steps and its text (`crate::one_release`).
//! - `release branch <name>`: what a branch releases by its name under the
//!   branch model (`docs/branching.md`; decisions 0026 and 0027), checked
//!   against the versions of the tree: on `release/<package>-X.Y.Z` and
//!   `hotfix/<package>-X.Y.Z` the package is never past X.Y.Z, and once at
//!   it (the release) its changelog has the section; on a `release/` branch
//!   of any other name (a release of several packages), every package
//!   released before has the section of its version. Prints `<kind>
//!   <package> <version>`, `coordinated`, or `none` for a branch that
//!   releases nothing by its name. Which names a pull request may come
//!   from is `crate::branches`.
//!
//! `cargo xtask check` runs `problems` too: the versions a package states
//! in more than one place agree, and every changelog has its sections.

use std::fs;
use std::path::Path;

use crate::branches::{self, Branch};
use crate::changelog;

/// A package with its own version line.
pub struct Package {
    /// The name the workflow and the tags use.
    pub name: &'static str,
    /// What the tag starts with; the version follows.
    pub tag_prefix: &'static str,
    /// The changelog, from the root of the repository.
    pub changelog: &'static str,
    /// Where the version is: the file, and how it is read.
    source: Source,
}

enum Source {
    /// `version = "x"` in the `[package]` or `[project]` table of a TOML file.
    Toml(&'static str, &'static str),
    /// The `<version>` of an artifact in a pom (`pom_version`).
    Pom(&'static str, &'static str),
    /// The `<Version>` element of a `.csproj` file.
    Csproj(&'static str),
    /// `project(<name> VERSION x ...)` in a CMakeLists.txt file.
    Cmake(&'static str),
    /// `<prefix>"x"` on a line of a source file (`from_line`).
    Line(&'static str, &'static str),
}

/// The published packages, in the order they are released.
pub const PACKAGES: [Package; 25] = [
    Package {
        name: "rust",
        tag_prefix: "rust-v",
        changelog: "crates/kmipkit/CHANGELOG.md",
        source: Source::Toml("crates/kmipkit/Cargo.toml", "[package]"),
    },
    Package {
        name: "c",
        tag_prefix: "c-v",
        changelog: "crates/kmipkit-ffi/CHANGELOG.md",
        source: Source::Toml("crates/kmipkit-ffi/Cargo.toml", "[package]"),
    },
    Package {
        name: "java",
        tag_prefix: "java-v",
        changelog: "bindings/java/CHANGELOG.md",
        source: Source::Pom("bindings/java/pom.xml", "kmipkit"),
    },
    Package {
        name: "csharp",
        tag_prefix: "csharp-v",
        changelog: "bindings/csharp/CHANGELOG.md",
        source: Source::Csproj("bindings/csharp/src/KmipKit/KmipKit.csproj"),
    },
    Package {
        name: "cpp",
        tag_prefix: "cpp-v",
        changelog: "bindings/cpp/CHANGELOG.md",
        source: Source::Cmake("bindings/cpp/CMakeLists.txt"),
    },
    Package {
        name: "python",
        tag_prefix: "python-v",
        changelog: "bindings/python/CHANGELOG.md",
        source: Source::Toml("bindings/python/pyproject.toml", "[project]"),
    },
    Package {
        name: "go",
        // The form Go asks of a module in a subdirectory.
        tag_prefix: "bindings/go/v",
        changelog: "bindings/go/CHANGELOG.md",
        source: Source::Line("bindings/go/version.go", "const ModuleVersion = "),
    },
    Package {
        name: "node",
        tag_prefix: "node-v",
        changelog: "bindings/node/CHANGELOG.md",
        source: Source::Line("bindings/node/package.json", "\"version\": "),
    },
    // After `rust`: its crate needs that of the library.
    Package {
        name: "probe",
        tag_prefix: "probe-v",
        changelog: "crates/kmipkit-probe/CHANGELOG.md",
        source: Source::Toml("crates/kmipkit-probe/Cargo.toml", "[package]"),
    },
    // Crypto-agility: `<package>-agility`, after the package of the core it
    // runs on, without whose release the workflow does not release it.
    Package {
        name: "rust-agility",
        tag_prefix: "rust-agility-v",
        changelog: "crates/kmipkit-agility/CHANGELOG.md",
        source: Source::Toml("crates/kmipkit-agility/Cargo.toml", "[package]"),
    },
    Package {
        name: "c-agility",
        tag_prefix: "c-agility-v",
        changelog: "crates/kmipkit-agility-ffi/CHANGELOG.md",
        source: Source::Toml("crates/kmipkit-agility-ffi/Cargo.toml", "[package]"),
    },
    Package {
        name: "java-agility",
        tag_prefix: "java-agility-v",
        changelog: "bindings/java-agility/CHANGELOG.md",
        source: Source::Pom("bindings/java-agility/pom.xml", "kmipkit-agility"),
    },
    Package {
        name: "csharp-agility",
        tag_prefix: "csharp-agility-v",
        changelog: "bindings/csharp-agility/CHANGELOG.md",
        source: Source::Csproj(
            "bindings/csharp-agility/src/KmipKit.Agility/KmipKit.Agility.csproj",
        ),
    },
    Package {
        name: "cpp-agility",
        tag_prefix: "cpp-agility-v",
        changelog: "bindings/cpp-agility/CHANGELOG.md",
        source: Source::Cmake("bindings/cpp-agility/CMakeLists.txt"),
    },
    Package {
        name: "python-agility",
        tag_prefix: "python-agility-v",
        changelog: "bindings/python-agility/CHANGELOG.md",
        source: Source::Toml("bindings/python-agility/pyproject.toml", "[project]"),
    },
    Package {
        name: "go-agility",
        tag_prefix: "bindings/go-agility/v",
        changelog: "bindings/go-agility/CHANGELOG.md",
        source: Source::Line("bindings/go-agility/version.go", "const ModuleVersion = "),
    },
    Package {
        name: "node-agility",
        tag_prefix: "node-agility-v",
        changelog: "bindings/node-agility/CHANGELOG.md",
        source: Source::Line("bindings/node-agility/package.json", "\"version\": "),
    },
    // The command line: after `rust`, `probe` and `rust-agility`, whose crates it
    // needs.
    Package {
        name: "cli",
        tag_prefix: "cli-v",
        changelog: "crates/kmipkit-cli/CHANGELOG.md",
        source: Source::Toml("crates/kmipkit-cli/Cargo.toml", "[package]"),
    },
    // The integrations with frameworks: after the jars and the NuGet
    // packages they need.
    Package {
        name: "java-spring-boot",
        tag_prefix: "java-spring-boot-v",
        changelog: "bindings/java-spring-boot/CHANGELOG.md",
        source: Source::Pom(
            "bindings/java-spring-boot/pom.xml",
            "kmipkit-spring-boot-starter",
        ),
    },
    Package {
        name: "csharp-aspnetcore",
        tag_prefix: "csharp-aspnetcore-v",
        changelog: "bindings/csharp-aspnetcore/CHANGELOG.md",
        source: Source::Csproj(
            "bindings/csharp-aspnetcore/src/KmipKit.AspNetCore/KmipKit.AspNetCore.csproj",
        ),
    },
    // The plugins of the editors: they need no package of the repository.
    Package {
        name: "vscode",
        tag_prefix: "vscode-v",
        changelog: "ides/vscode/CHANGELOG.md",
        source: Source::Line("ides/vscode/package.json", "\"version\": "),
    },
    Package {
        name: "jetbrains",
        tag_prefix: "jetbrains-v",
        changelog: "ides/jetbrains/CHANGELOG.md",
        source: Source::Line("ides/jetbrains/build.gradle.kts", "version = "),
    },
    // The Terraform provider: its programs have the C library inside, built
    // from the same commit.
    Package {
        name: "terraform",
        tag_prefix: "terraform-v",
        changelog: "bindings/go-terraform/CHANGELOG.md",
        source: Source::Line("bindings/go-terraform/main.go", "const version = "),
    },
    // The image for Kubernetes: its program has the library inside, of the
    // same commit.
    Package {
        name: "kubernetes",
        tag_prefix: "kubernetes-v",
        changelog: "crates/kmipkit-kubernetes/CHANGELOG.md",
        source: Source::Toml("crates/kmipkit-kubernetes/Cargo.toml", "[package]"),
    },
    // The PKCS#11 module: it has the library inside, of the same commit.
    Package {
        name: "pkcs11",
        tag_prefix: "pkcs11-v",
        changelog: "crates/kmipkit-pkcs11/CHANGELOG.md",
        source: Source::Toml("crates/kmipkit-pkcs11/Cargo.toml", "[package]"),
    },
];

/// What the manifest of a crate says before the version of `kmipkit` it
/// needs.
const CRATE_NEEDS: &str = "kmipkit = { path = \"../kmipkit\", version = ";

/// What a `go.mod` says before the version of the core's module it needs.
const GO_NEEDS: &str = "github.com/garaguv/KMIPKit/bindings/go v";

/// What the manifests say before the version of the image.
const IMAGE: &str = "image: ghcr.io/garaguv/kmipkit-kubernetes:";

/// Other places that state the version of a package, which must agree: its
/// own, and what the packages written against it ask for. With an older
/// number, what is published would accept a core that lacks what the
/// package uses. (C# and the C library take it from the core's own file.)
const ALSO: [(&str, &str, &str); 21] = [
    ("rust", "crates/kmipkit-probe/Cargo.toml", CRATE_NEEDS),
    ("rust", "crates/kmipkit-agility/Cargo.toml", CRATE_NEEDS),
    (
        "python",
        "bindings/python-agility/pyproject.toml",
        "dependencies = [\"kmipkit>=",
    ),
    (
        "cpp",
        "bindings/cpp-agility/CMakeLists.txt",
        "set(KMIPKIT_CPP_NEEDED ",
    ),
    ("go", "bindings/go-agility/go.mod", GO_NEEDS),
    (
        "node",
        "bindings/node-agility/package.json",
        "\"kmipkit\": \"~",
    ),
    // Released with `go`, at its version (its tag: release.yml).
    ("go", "bindings/go/otel/go.mod", GO_NEEDS),
    ("go", "verifications/runners/go/go.mod", GO_NEEDS),
    ("go", "bindings/go-terraform/go.mod", GO_NEEDS),
    (
        "kubernetes",
        "crates/kmipkit-kubernetes/manifests/operator.yaml",
        IMAGE,
    ),
    (
        "kubernetes",
        "crates/kmipkit-kubernetes/manifests/csi-provider.yaml",
        IMAGE,
    ),
    (
        "python",
        "bindings/python/src/kmipkit/__init__.py",
        "__version__ = ",
    ),
    (
        "python-agility",
        "bindings/python-agility/src/kmipkit_agility/__init__.py",
        "__version__ = ",
    ),
    (
        "cpp",
        "bindings/cpp/include/kmipkit/version.hpp",
        "inline constexpr std::string_view kBindingVersion = ",
    ),
    // The releases of the C libraries the command kmipkit-library and the
    // options of CMake download: those of this commit.
    (
        "c",
        "bindings/go/cmd/kmipkit-library/main.go",
        "cVersion       = ",
    ),
    (
        "c-agility",
        "bindings/go/cmd/kmipkit-library/main.go",
        "agilityVersion = ",
    ),
    ("c", "bindings/cpp/CMakeLists.txt", "set(KMIPKIT_C_RELEASE "),
    (
        "c-agility",
        "bindings/cpp-agility/CMakeLists.txt",
        "set(KMIPKIT_AGILITY_C_RELEASE ",
    ),
    ("rust", "crates/kmipkit-cli/Cargo.toml", CRATE_NEEDS),
    (
        "probe",
        "crates/kmipkit-cli/Cargo.toml",
        "kmipkit-probe = { path = \"../kmipkit-probe\", version = ",
    ),
    (
        "rust-agility",
        "crates/kmipkit-cli/Cargo.toml",
        "kmipkit-agility = { path = \"../kmipkit-agility\", version = ",
    ),
];

/// The poms that need a jar of this repository, the package and the
/// artifact: with another version, Maven would take a released jar instead
/// of the one just built.
const NEED_JAR: [(&str, &str, &str); 6] = [
    ("java", "bindings/java-agility/pom.xml", "kmipkit"),
    ("java", "verifications/runners/java/pom.xml", "kmipkit"),
    ("java", "bindings/java-spring-boot/pom.xml", "kmipkit"),
    (
        "java-agility",
        "bindings/java-spring-boot/pom.xml",
        "kmipkit-agility",
    ),
    (
        "java-agility",
        "verifications/runners/java/pom.xml",
        "kmipkit-agility",
    ),
    (
        "java-spring-boot",
        "bindings/java-spring-boot/examples/pom.xml",
        "kmipkit-spring-boot-starter",
    ),
];

fn read(root: &Path, file: &str) -> Result<String, String> {
    fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"))
}

fn quoted(text: &str) -> Option<String> {
    let text = text.trim();
    let text = text.strip_prefix('"')?;
    Some(text[..text.find('"')?].to_string())
}

/// What follows `prefix` at the start of a line, with or without quotes.
pub(crate) fn from_line(text: &str, prefix: &str) -> Option<String> {
    let rest = text
        .lines()
        .find_map(|line| line.trim().strip_prefix(prefix))?;
    rest.trim_start_matches('"')
        .split(|c: char| c == '"' || c == ')' || c.is_whitespace())
        .next()
        .map(String::from)
}

/// The `<version>` after the `<artifactId>` of `artifact` in a pom: its own
/// in that of the package, the one needed in those that depend on it.
fn pom_version(text: &str, artifact: &str) -> Option<String> {
    let rest = text
        .split_once(&format!("<artifactId>{artifact}</artifactId>"))?
        .1;
    let rest = rest.split_once("<version>")?.1;
    Some(rest.split_once("</version>")?.0.trim().to_string())
}

impl Package {
    /// The version the package's own file states.
    pub fn version(&self, root: &Path) -> Result<String, String> {
        self.version_in(|file| read(root, file))
    }

    /// The same, of files that `read` gives: those of a tag.
    pub(crate) fn version_in(
        &self,
        read: impl Fn(&str) -> Result<String, String>,
    ) -> Result<String, String> {
        let (file, found) = match self.source {
            Source::Toml(file, table) => {
                let text = read(file)?;
                let mut inside = false;
                let mut found = None;
                for line in text.lines() {
                    if line.starts_with('[') {
                        inside = line.trim() == table;
                    } else if inside && let Some(rest) = line.strip_prefix("version = ") {
                        found = quoted(rest);
                        break;
                    }
                }
                (file, found)
            }
            Source::Pom(file, artifact) => {
                let text = read(file)?;
                (file, pom_version(&text, artifact))
            }
            Source::Csproj(file) => {
                let text = read(file)?;
                let found = text.find("<Version>").and_then(|start| {
                    let open = start + "<Version>".len();
                    let close = text[open..].find("</Version>")?;
                    Some(text[open..open + close].trim().to_string())
                });
                (file, found)
            }
            Source::Cmake(file) => {
                let text = read(file)?;
                let found = text.lines().find_map(|line| {
                    let rest = line.trim().strip_prefix("project(")?;
                    let after = rest.split_once("VERSION ")?.1;
                    let version = after
                        .split(|c: char| c.is_whitespace() || c == ')')
                        .next()?;
                    Some(version.to_string())
                });
                (file, found)
            }
            Source::Line(file, prefix) => (file, from_line(&read(file)?, prefix)),
        };
        let version = found.ok_or_else(|| format!("{file}: no version of the package"))?;
        if !is_version(&version) {
            return Err(format!("{file}: `{version}` is not a version X.Y.Z"));
        }
        Ok(version)
    }

    /// The tag of a version.
    pub fn tag(&self, version: &str) -> String {
        format!("{}{version}", self.tag_prefix)
    }

    /// The file that states the version.
    fn file(&self) -> &'static str {
        match self.source {
            Source::Toml(file, _)
            | Source::Pom(file, _)
            | Source::Csproj(file)
            | Source::Cmake(file)
            | Source::Line(file, _) => file,
        }
    }
}

/// The numbers of an `X.Y.Z`.
pub(crate) fn numbers(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.split('.').map(|part| part.parse::<u64>().ok());
    let found = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(found)
}

/// What a branch releases, by its name (`crate::branches::parse`), checked
/// against the versions and changelogs of the tree at `root`:
///
/// - `release/<package>-X.Y.Z` and `hotfix/<package>-X.Y.Z`: the package
///   is never past X.Y.Z. Below it, the branch is being worked on; at it,
///   the branch is the release, and the changelog has its section. Prints
///   `release <package> X.Y.Z` or `hotfix <package> X.Y.Z`.
/// - `release/<any other name>`: a release of every package whose version
///   is bumped on it, as from `main`; every package released before has a
///   section for its version (what `cargo xtask check` asks too). Prints
///   `coordinated`.
/// - Any other name releases nothing by its name: prints `none`. (`main`
///   releases by the rules of the release workflow.)
pub fn check_branch(root: &Path, name: &str) -> Result<String, String> {
    let name = name.strip_prefix("refs/heads/").unwrap_or(name);
    let (kind, package, named) = match branches::parse(name)? {
        Branch::PackageRelease { package, version } => ("release", package, version),
        Branch::Hotfix { package, version } => ("hotfix", package, version),
        Branch::Coordinated => {
            let found = problems(root);
            if !found.is_empty() {
                return Err(format!(
                    "`{name}` releases every package whose version is bumped on it, and:\n{}",
                    found.join("\n")
                ));
            }
            return Ok("coordinated".to_string());
        }
        Branch::Main | Branch::Work(_) | Branch::Other => return Ok("none".to_string()),
    };
    let package = PACKAGES
        .iter()
        .find(|p| p.name == package)
        .expect("parse returns a name of PACKAGES");
    let version = package.version(root)?;
    if numbers(&version) > numbers(&named) {
        return Err(format!(
            "`{name}`: {} says {} {version}, past {named}: a branch is named for the release it \
             leads to (docs/branching.md)",
            package.file(),
            package.name,
        ));
    }
    if version == named {
        let text = read(root, package.changelog)?;
        if !dated(&text, &version) {
            return Err(format!(
                "`{name}`: {} {version} is the release of this branch, and {} has no section \
                 `## [{version}] - <date>`: move the lines under Unreleased there \
                 (docs/releases.md)",
                package.name, package.changelog
            ));
        }
        let changes = changelog::changes(root).map_err(|wrong| wrong.join("\n"))?;
        if changelog::waits(&changes, package.changelog) {
            return Err(format!(
                "`{name}`: {} {version} is the release of this branch, and a change of it still \
                 waits in {}: run `cargo xtask changelog gather` and move it to the section of \
                 the version (docs/releases.md)",
                package.name,
                changelog::CHANGES
            ));
        }
    }
    Ok(format!("{kind} {} {named}", package.name))
}

/// `X.Y.Z`, three numbers: what SemVer calls a release (no pre-release, no
/// build metadata, which the project does not use).
pub(crate) fn is_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        && parts
            .iter()
            .all(|part| *part == "0" || !part.starts_with('0'))
        && numbers(text).is_some()
}

/// The sections of a changelog: the text inside the brackets of each
/// `## [...]` heading, and the lines under it.
fn sections(text: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("## [") {
            let name = rest.split(']').next().unwrap_or_default().to_string();
            found.push((name, String::new()));
        } else if let Some((_, body)) = found.last_mut() {
            // The links at the end of the file are not part of a section.
            if is_link_definition(line) {
                continue;
            }
            body.push_str(line);
            body.push('\n');
        }
    }
    for (_, body) in &mut found {
        *body = body.trim().to_string();
    }
    found
}

/// Whether a line of a changelog is one of the links at its end.
pub(crate) fn is_link_definition(line: &str) -> bool {
    line.starts_with('[') && line.contains("]: ")
}

/// Whether the changelog has the section of a release of `version`:
/// `## [X.Y.Z] - YYYY-MM-DD`. What is under *Unreleased* is not released, and
/// neither is a section with no date.
fn dated(text: &str, version: &str) -> bool {
    text.lines().any(|line| {
        line.strip_prefix(&format!("## [{version}] - "))
            .is_some_and(|date| {
                let date = date.trim_end();
                date.len() == 10
                    && date.bytes().enumerate().all(|(at, byte)| match at {
                        4 | 7 => byte == b'-',
                        _ => byte.is_ascii_digit(),
                    })
                    && is_day(date)
            })
    })
}

/// Whether a `YYYY-MM-DD` is a day of the calendar.
fn is_day(date: &str) -> bool {
    let number = |range: std::ops::Range<usize>| date[range].parse::<u32>().unwrap_or(0);
    let (year, month, day) = (number(0..4), number(5..7), number(8..10));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => 28 + u32::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    };
    year > 0 && (1..=days).contains(&day)
}

/// The lines of `release versions`: what the release workflow decides from.
/// `ready` is the word without which it releases nothing of a package.
fn versions(root: &Path) -> Result<String, String> {
    let mut out = String::new();
    let changes = changelog::changes(root).map_err(|wrong| wrong.join("\n"))?;
    for package in &PACKAGES {
        let version = package.version(root)?;
        let state = if !dated(&read(root, package.changelog)?, &version) {
            "unreleased"
        } else if changelog::waits(&changes, package.changelog) {
            "ungathered"
        } else {
            "ready"
        };
        let tag = package.tag(&version);
        out.push_str(&format!("{} {version} {tag} {state}\n", package.name));
    }
    Ok(out)
}

/// The section of a version in the text of a changelog; with
/// `or_unreleased`, what is under *Unreleased* if there is none (for a run
/// that publishes nothing).
pub(crate) fn section(text: &str, version: &str, or_unreleased: bool) -> Option<String> {
    let all = sections(text);
    let find = |wanted: &str| all.iter().find(|(name, _)| name == wanted);
    if let Some((_, body)) = find(version) {
        return Some(format!("{body}\n"));
    }
    let (_, body) = find("Unreleased").filter(|_| or_unreleased)?;
    Some(format!(
        "(No section for {version}: what is under Unreleased.)\n\n{body}\n"
    ))
}

/// The last version of a package that has a release of its own: later ones
/// are in the release of KMIPKit (decision 0078).
pub(crate) fn last_alone(package: &str) -> &'static str {
    match package {
        "rust-agility" | "c-agility" | "go-agility" | "vscode" | "jetbrains" => "1.2.0",
        "probe" => "1.1.0",
        _ => "1.3.0",
    }
}

/// The checksums of a package's files, in a release. It is uploaded after
/// them: that it is there says that they all are.
pub(crate) fn sums_file(package: &str, version: &str) -> String {
    format!("SHA256SUMS-{package}-{version}")
}

/// The list of packages in a release, in order: the libraries, by language.
pub(crate) const LIBRARIES: [(&str, &[&str]); 8] = [
    ("Rust", &["rust", "rust-agility"]),
    ("C", &["c", "c-agility"]),
    ("Java", &["java", "java-agility", "java-spring-boot"]),
    ("C#", &["csharp", "csharp-agility", "csharp-aspnetcore"]),
    ("C++", &["cpp", "cpp-agility"]),
    ("Python", &["python", "python-agility"]),
    ("Go", &["go", "go-agility"]),
    ("Node.js", &["node", "node-agility"]),
];
/// And then what is not a library.
pub(crate) const OTHERS: [(&str, &[&str]); 3] = [
    ("CLI", &["cli", "probe"]),
    ("IDE plugins", &["vscode", "jetbrains"]),
    ("Integrations", &["pkcs11", "kubernetes", "terraform"]),
];

/// Where a package's version is published, and how to install it, for the
/// text of a release. `repo` is `owner/name` on GitHub.
pub(crate) struct Install {
    /// Its name in the list of packages.
    pub(crate) name: &'static str,
    /// The registry's page of the version, or none (C: the GitHub release).
    pub(crate) registry: Option<(&'static str, String)>,
    /// The guide that says how to install it, from the root.
    pub(crate) guide: &'static str,
}

pub(crate) fn install(package: &str, version: &str, repo: &str) -> Install {
    match package {
        "rust" => Install {
            name: "Library",
            registry: Some((
                "crates.io",
                format!("https://crates.io/crates/kmipkit/{version}"),
            )),
            guide: "docs/rust.md#installation",
        },
        "c" => Install {
            name: "Library",
            registry: None,
            guide: "docs/c/building.md#from-a-release-archive",
        },
        "java" => Install {
            name: "Library",
            registry: Some((
                "Maven Central",
                format!(
                    "https://central.sonatype.com/artifact/io.github.kmipkit/kmipkit/{version}"
                ),
            )),
            guide: "docs/java/install.md",
        },
        "csharp" => Install {
            name: "Library",
            registry: Some((
                "NuGet",
                format!("https://www.nuget.org/packages/KmipKit/{version}"),
            )),
            guide: "docs/csharp/install.md",
        },
        "cpp" => Install {
            name: "Library",
            registry: None,
            guide: "docs/cpp/install.md",
        },
        "python" => Install {
            name: "Library",
            registry: Some((
                "PyPI",
                format!("https://pypi.org/project/kmipkit/{version}/"),
            )),
            guide: "docs/python/install.md",
        },
        "node" => Install {
            name: "Library",
            registry: Some((
                "npm",
                format!("https://www.npmjs.com/package/kmipkit/v/{version}"),
            )),
            guide: "docs/node/install.md",
        },
        "probe" => Install {
            name: "Profile probe",
            registry: Some((
                "crates.io",
                format!("https://crates.io/crates/kmipkit-probe/{version}"),
            )),
            guide: "docs/probe.md#installing-it",
        },
        "vscode" => Install {
            name: "VS Code",
            // Not in its marketplaces yet: with a link here, it would lead nowhere.
            registry: None,
            guide: "docs/editors.md#vs-code",
        },
        "jetbrains" => Install {
            name: "JetBrains IDEs",
            // As the one of VS Code.
            registry: None,
            guide: "docs/editors.md#jetbrains-ides",
        },
        "terraform" => Install {
            name: "Terraform",
            // Not in the registry yet.
            registry: None,
            guide: "docs/terraform.md",
        },
        "kubernetes" => Install {
            name: "Kubernetes",
            registry: Some((
                "ghcr.io",
                "https://github.com/garaguv/KMIPKit/pkgs/container/kmipkit-kubernetes".to_string(),
            )),
            guide: "docs/kubernetes.md",
        },
        "pkcs11" => Install {
            name: "PKCS#11",
            registry: None,
            guide: "docs/pkcs11.md",
        },
        "cli" => Install {
            name: "Command line",
            registry: Some((
                "crates.io",
                format!("https://crates.io/crates/kmipkit-cli/{version}"),
            )),
            guide: "docs/cli.md#install",
        },
        "rust-agility" => Install {
            name: "Crypto-agility",
            registry: Some((
                "crates.io",
                format!("https://crates.io/crates/kmipkit-agility/{version}"),
            )),
            guide: "docs/rust/agility.md",
        },
        "c-agility" => Install {
            name: "Crypto-agility",
            registry: None,
            guide: "docs/c/agility.md",
        },
        "java-agility" => Install {
            name: "Crypto-agility",
            registry: Some((
                "Maven Central",
                format!(
                    "https://central.sonatype.com/artifact/io.github.kmipkit/kmipkit-agility/{version}"
                ),
            )),
            guide: "docs/java/agility.md",
        },
        "java-spring-boot" => Install {
            name: "Spring Boot",
            registry: Some((
                "Maven Central",
                format!(
                    "https://central.sonatype.com/artifact/io.github.kmipkit/kmipkit-spring-boot-starter/{version}"
                ),
            )),
            guide: "docs/java/spring-boot.md",
        },
        "csharp-aspnetcore" => Install {
            name: "ASP.NET Core",
            registry: Some((
                "NuGet",
                format!("https://www.nuget.org/packages/KmipKit.AspNetCore/{version}"),
            )),
            guide: "docs/csharp/aspnetcore.md",
        },
        "csharp-agility" => Install {
            name: "Crypto-agility",
            registry: Some((
                "NuGet",
                format!("https://www.nuget.org/packages/KmipKit.Agility/{version}"),
            )),
            guide: "docs/csharp/agility.md",
        },
        "cpp-agility" => Install {
            name: "Crypto-agility",
            registry: None,
            guide: "docs/cpp/agility.md",
        },
        "python-agility" => Install {
            name: "Crypto-agility",
            registry: Some((
                "PyPI",
                format!("https://pypi.org/project/kmipkit-agility/{version}/"),
            )),
            guide: "docs/python/agility.md",
        },
        "go-agility" => Install {
            name: "Crypto-agility",
            registry: Some((
                "pkg.go.dev",
                format!("https://pkg.go.dev/github.com/{repo}/bindings/go-agility@v{version}"),
            )),
            guide: "docs/go/agility.md",
        },
        "node-agility" => Install {
            name: "Crypto-agility",
            registry: Some((
                "npm",
                format!("https://www.npmjs.com/package/kmipkit-agility/v/{version}"),
            )),
            guide: "docs/node/agility.md",
        },
        _ => Install {
            name: "Library",
            registry: Some((
                "pkg.go.dev",
                format!("https://pkg.go.dev/github.com/{repo}/bindings/go@v{version}"),
            )),
            guide: "docs/go/install.md",
        },
    }
}

/// What `sboms` says of an SBOM that has OpenSSL among what is
/// built in, of one that has not, and of one with no components: `holds`
/// looks for these words.
const BUILT_IN: &str = "with OpenSSL built in";
const SYSTEM: &str = "the system's OpenSSL, which is not inside";
const NOTHING: &str = "nothing of others is inside";

/// The SBOMs of a package's release: the name
/// before the version, what follows the version, and what it covers. A
/// package with none here cannot be released.
pub(crate) fn sboms(package: &str) -> Vec<(&'static str, &'static str, String)> {
    const OWN: &str = "What the package itself needs or can use";
    const CRATES: &str = "the crates it is built from";
    let own = |name| (name, "", OWN.to_string());
    let system = |name, what: &str| {
        let covers = format!("{what}: {CRATES}. It uses {SYSTEM}");
        (name, "-system-openssl", covers)
    };
    let built_in = |name, what: &str| {
        let covers = format!("{what}: {CRATES}, {BUILT_IN}");
        (name, "-vendored-openssl", covers)
    };
    let archives = |name, what: &str| {
        vec![
            system(name, &format!("{what} of the Linux archives")),
            built_in(name, &format!("{what} of the macOS and Windows archives")),
        ]
    };
    // The jars and the NuGet and npm packages: two libraries for Linux.
    let carries = |name, library| {
        let others = "The C library inside for macOS, Windows and any other Linux";
        vec![
            own(name),
            system(library, "The C library inside for a Linux with OpenSSL 3"),
            built_in(library, others),
        ]
    };
    let wheels = |name, library| {
        let inside = "The C library inside the wheels";
        vec![own(name), built_in(library, inside)]
    };
    let sources = format!("{OWN}. The C library is not inside: its own release has its SBOMs");
    let on_core = format!(
        "{OWN}. The C library is not inside: it comes with the core's package, whose release has \
         its SBOMs"
    );
    let a_crate = "The crate: every crate it can bring, with all its features, on any platform";
    let plugin = format!("The plugin: {NOTHING}");
    let program = |what| format!("{what}: {CRATES}, {BUILT_IN}");
    match package {
        "rust" => vec![("kmipkit", "", a_crate.into())],
        "rust-agility" => vec![("kmipkit-agility", "", a_crate.into())],
        "c" => archives("kmipkit_c", "The library"),
        "c-agility" => archives("kmipkit_agility_c", "The library"),
        "probe" => archives("kmipkit-probe", "The program"),
        "cli" => archives("kmipkit-cli", "The program"),
        "java" | "node" => carries("kmipkit", "kmipkit_c"),
        "csharp" => carries("KmipKit", "kmipkit_c"),
        "java-agility" | "node-agility" => carries("kmipkit-agility", "kmipkit_agility_c"),
        "csharp-agility" => carries("KmipKit.Agility", "kmipkit_agility_c"),
        "python" => wheels("kmipkit", "kmipkit_c"),
        "python-agility" => wheels("kmipkit-agility", "kmipkit_agility_c"),
        "java-spring-boot" => vec![("kmipkit-spring-boot-starter", "", on_core)],
        "csharp-aspnetcore" => vec![("KmipKit.AspNetCore", "", on_core)],
        "cpp" => vec![("kmipkit-cpp", "", sources)],
        "cpp-agility" => vec![("kmipkit-agility-cpp", "", sources)],
        "go" => vec![
            ("kmipkit-go", "", sources),
            (
                GO_OTEL,
                "",
                "What the module `bindings/go/otel` needs, tagged with this release".into(),
            ),
        ],
        "go-agility" => vec![("kmipkit-agility-go", "", sources)],
        "terraform" => vec![
            (
                "terraform-provider-kmip",
                "",
                "The program: its Go modules and the C library inside".into(),
            ),
            (
                "terraform-provider-kmip",
                "-kmipkit_c",
                program("That C library"),
            ),
        ],
        "kubernetes" => vec![(
            "kmipkit-kubernetes",
            "",
            program("The program in the image"),
        )],
        "pkcs11" => vec![
            ("kmipkit-pkcs11", "", program("The module")),
            system(
                "kmipkit-pkcs11",
                "The module of the archives with that in their name",
            ),
        ],
        "vscode" => vec![("kmipkit", "", plugin)],
        "jetbrains" => vec![("kmipkit-jetbrains", "", plugin)],
        _ => Vec::new(),
    }
}

/// The SBOM of the second Go module, which a hotfix of a line before 1.2
/// does not have.
const GO_OTEL: &str = "kmipkit-go-otel";

/// The SBOMs among the names of a package's files, each with what it covers.
/// An error if one is missing, or is not known here.
pub(crate) fn check_sboms(
    package: &Package,
    version: &str,
    names: &[&str],
) -> Result<Vec<(String, String)>, String> {
    let mut left: Vec<&str> = names.to_vec();
    left.retain(|name| name.ends_with(".cdx.json"));
    let mut found = Vec::new();
    for (base, suffix, covers) in sboms(package.name) {
        // The C library inside a package has a version of its own.
        let library = base == "kmipkit_c" || base == "kmipkit_agility_c";
        let inside = library && !matches!(package.name, "c" | "c-agility");
        let position = left.iter().position(|name| {
            name.strip_prefix(base)
                .and_then(|rest| rest.strip_prefix('-'))
                .and_then(|rest| rest.strip_suffix(".cdx.json"))
                .and_then(|rest| rest.strip_suffix(suffix))
                .is_some_and(|its| its == version || (inside && is_version(its)))
        });
        match position {
            Some(position) => found.push((left.remove(position).to_string(), covers)),
            None if base == GO_OTEL => {}
            None => {
                return Err(format!(
                    "{} {version}: no SBOM {base}-<version>{suffix}.cdx.json among its files",
                    package.name
                ));
            }
        }
    }
    if found.is_empty() || !left.is_empty() {
        return Err(format!(
            "{} {version}: `sboms` (crates/xtask/src/release.rs) does not say what these \
             cover: {left:?}",
            package.name
        ));
    }
    Ok(found)
}

/// Whether the SBOM `text` holds what `sboms` says of it.
pub(crate) fn holds(name: &str, text: &str, covers: &str) -> Result<(), String> {
    let text: String = text.split_whitespace().collect();
    let openssl = text.contains(r#""name":"openssl-src""#);
    let wrong = if !text.contains(r#""bomFormat":"CycloneDX""#) {
        "it is not CycloneDX in JSON"
    } else if covers.contains(BUILT_IN) && !openssl {
        "it has no openssl-src, and OpenSSL should be built in"
    } else if covers.contains(SYSTEM) && openssl {
        "it has openssl-src, and OpenSSL should be the system's"
    } else if covers.contains(NOTHING) != text.contains(r#""components":[]"#) {
        "it has no components and should, or the reverse"
    } else {
        return Ok(());
    };
    Err(format!("{name}: {wrong}"))
}

/// The copies of the repository's LICENSE that go in what is published: a
/// package is only what is under its own directory. (The jar takes the
/// repository's, and the archive of the C library too.)
const LICENSES: [&str; 18] = [
    "crates/kmipkit/LICENSE",
    "crates/kmipkit-probe/LICENSE",
    "crates/kmipkit-cli/LICENSE",
    "bindings/cpp/LICENSE",
    "bindings/python/LICENSE",
    "bindings/go/LICENSE",
    "bindings/go/otel/LICENSE",
    "bindings/node/LICENSE",
    "crates/kmipkit-agility/LICENSE",
    "bindings/cpp-agility/LICENSE",
    "bindings/python-agility/LICENSE",
    "bindings/go-agility/LICENSE",
    "bindings/node-agility/LICENSE",
    "ides/vscode/LICENSE",
    "ides/jetbrains/LICENSE",
    "bindings/go-terraform/LICENSE",
    "crates/kmipkit-kubernetes/LICENSE",
    "crates/kmipkit-pkcs11/LICENSE",
];

/// What is wrong with the copies of the licence, one line each.
fn licenses(root: &Path) -> Vec<String> {
    let of_the_repository = match read(root, "LICENSE") {
        Ok(text) => text,
        Err(problem) => return vec![problem],
    };
    let copies = LICENSES.iter().map(|file| match read(root, file) {
        Ok(text) if text == of_the_repository => None,
        Ok(_) => Some(format!("{file}: it is not the LICENSE of the repository")),
        Err(problem) => Some(problem),
    });
    copies.flatten().collect()
}

/// What is wrong with the versions, the changelogs and the licences, one
/// line each.
pub fn problems(root: &Path) -> Vec<String> {
    let mut found = licenses(root);
    found.extend(changelog::changes(root).err().unwrap_or_default());
    for package in &PACKAGES {
        let version = match package.version(root) {
            Ok(version) => version,
            Err(problem) => {
                found.push(problem);
                continue;
            }
        };
        let mut stated: Vec<_> = ALSO
            .iter()
            .filter(|(name, ..)| *name == package.name)
            .map(|(_, file, prefix)| (file, read(root, file).map(|text| from_line(&text, prefix))))
            .collect();
        stated.extend(
            NEED_JAR
                .iter()
                .filter(|(name, ..)| *name == package.name)
                .map(|(_, file, artifact)| {
                    (
                        file,
                        read(root, file).map(|text| pom_version(&text, artifact)),
                    )
                }),
        );
        for (file, also) in stated {
            match also {
                Ok(Some(also)) if also == version => {}
                Ok(other) => found.push(format!(
                    "{file}: the version of {} is {}, and the package's is {version}",
                    package.name,
                    other.unwrap_or_else(|| "missing".into())
                )),
                Err(problem) => found.push(problem),
            }
        }
        let text = match read(root, package.changelog) {
            Ok(text) => text,
            Err(problem) => {
                found.push(problem);
                continue;
            }
        };
        let all = sections(&text);
        if !all.iter().any(|(name, _)| name == "Unreleased") {
            found.push(format!(
                "{}: no `## [Unreleased]` section",
                package.changelog
            ));
        }
        // Once a package has been released, its version is released with a
        // section of its own: a version changed without one is caught here,
        // not when the release fails.
        let released = all.iter().any(|(name, _)| is_version(name));
        if released && !dated(&text, &version) {
            found.push(format!(
                "{}: version {version} has no section `## [{version}] - <date>`",
                package.changelog
            ));
        }
    }
    found
}

/// `cargo xtask release ...`.
pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let usage = "usage: cargo xtask release versions | branch <name> | files ... | plan ...";
    match args.first().map(String::as_str) {
        Some("versions") => {
            let found = problems(root);
            if !found.is_empty() {
                return Err(found.join("\n"));
            }
            print!("{}", versions(root)?);
            Ok(())
        }
        Some("files" | "plan") => crate::one_release::run(root, args),
        Some("branch") => {
            let name = args.get(1).ok_or(usage)?;
            println!("{}", check_branch(root, name)?);
            Ok(())
        }
        _ => Err(usage.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn a_version_is_three_numbers() {
        assert!(is_version("0.1.0"));
        assert!(is_version("10.20.30"));
        assert!(!is_version("0.1"));
        assert!(!is_version("0.1.0-rc.1"));
        assert!(!is_version("01.1.0"));
        assert!(!is_version("v0.1.0"));
        // Past what a number holds: refused, not a panic further on.
        assert!(!is_version("0.1.18446744073709551616"));
    }

    #[test]
    fn the_sections_of_a_changelog_are_found() {
        let text = "# Changelog\n\nIntro.\n\n## [Unreleased]\n\n### Fixed\n- b\n\n\
                    ## [0.2.0] - 2027-01-02\n\n### Added\n- a\n\n\
                    [0.2.0]: https://example.com\n";
        let found = sections(text);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], ("Unreleased".into(), "### Fixed\n- b".into()));
        assert_eq!(found[1], ("0.2.0".into(), "### Added\n- a".into()));
    }

    #[test]
    fn every_package_of_the_repository_has_a_version_and_a_changelog() {
        assert_eq!(problems(&root()), Vec::<String>::new());
        for package in &PACKAGES {
            let version = package.version(&root()).unwrap();
            assert!(package.tag(&version).ends_with(&version));
            let text = read(&root(), package.changelog).unwrap();
            section(&text, &version, true).unwrap();
        }
        assert_eq!(PACKAGES[4].tag("1.2.3"), "cpp-v1.2.3");
        assert_eq!(PACKAGES[6].tag("1.2.3"), "bindings/go/v1.2.3");
    }

    #[test]
    fn a_version_is_ready_once_its_section_has_a_date() {
        let text = "# Changelog\n\n## [Unreleased]\n\n- b\n\n## [0.2.0] - 2027-01-02\n\n- a\n";
        assert!(dated(text, "0.2.0"));
        assert!(!dated(text, "0.1.0"));
        assert!(!dated(text, "0.2"));
        for heading in [
            "## [Unreleased]",
            "## [0.1.0]",
            "## [0.1.0] - Unreleased",
            "## [0.1.0] - 2027-1-2",
            "## [0.1.0] - 2027-02-29",
            "## [0.1.0] - 2027-13-01",
            "## [0.1.0] - 0000-00-00",
            "## 0.1.0 - 2027-01-02",
            "### [0.1.0] - 2027-01-02",
            "- [0.1.0] - 2027-01-02",
        ] {
            assert!(!dated(heading, "0.1.0"), "{heading}");
        }
        // What the workflow reads: a word for each package, whatever it is.
        for line in versions(&root()).unwrap().lines() {
            let words: Vec<&str> = line.split(' ').collect();
            assert_eq!(words.len(), 4, "{line}");
            assert!(
                ["ready", "unreleased", "ungathered"].contains(&words[3]),
                "{line}"
            );
        }
    }

    /// The script of the step `step` of the job `job` of the release workflow.
    fn script(job: &str, step: &str) -> String {
        let workflow = fs::read_to_string(root().join(".github/workflows/release.yml")).unwrap();
        let job = workflow.split(&format!("\n  {job}:\n")).nth(1).unwrap();
        let step = job.split(&format!("      - name: {step}\n")).nth(1);
        step.unwrap()
            .split("        run: |\n")
            .nth(1)
            .unwrap()
            .lines()
            .take_while(|line| line.is_empty() || line.starts_with("          "))
            .map(|line| format!("{}\n", line.get(10..).unwrap_or_default()))
            .collect()
    }

    /// The step `Decide` of the release workflow, the script itself, with
    /// the packages `lines` (`release versions`) and the tags `tags`. Gives what it writes in its output, or its error.
    #[cfg(target_os = "linux")]
    fn decide(lines: &str, tags: &[&str], set: &[(&str, &str)]) -> Result<String, String> {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        // The commit is made here: a test names it as the shell does.
        let script = format!(
            "SHA=$(eval echo \"$SHA\")\nprintf '%s' \"${{LISTED:-}}\" > listed.txt\n{}",
            script("plan", "Decide")
        );
        let dir = tree("0.0.0", "");
        let run = |program: &mut Command| {
            let output = program.current_dir(&dir).output().unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            (output.status.success(), text)
        };
        let git = |arguments: &[&str]| {
            let (done, said) = run(Command::new("git").args(arguments));
            assert!(done, "git {arguments:?}: {said}");
        };
        git(&["init", "-q"]);
        let named = ["-c", "user.name=t", "-c", "user.email=t@localhost"];
        git(&[&named[..], &["commit", "-q", "--allow-empty", "-m", "x"]].concat());
        for tag in tags {
            git(&["-c", "tag.gpgSign=false", "tag", tag]);
        }
        // `cargo xtask release versions` gives the lines of the test, and
        // `release branch` what it says of hotfix/c-0.2.1.
        let cargo = dir.join("bin/cargo");
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(dir.join("lines"), lines).unwrap();
        fs::write(
            &cargo,
            "#!/bin/sh\nif [ \"$3\" = versions ]; then cat lines; else echo hotfix c 0.2.1; fi\n",
        )
        .unwrap();
        fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(dir.join("output"), "").unwrap();
        fs::write(dir.join("summary"), "").unwrap();
        let path = format!(
            "{}:{}",
            dir.join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let mut bash = Command::new("bash");
        bash.args(["-e", "-c", &script])
            .env("PATH", path)
            .env("GITHUB_OUTPUT", dir.join("output"))
            .env("GITHUB_STEP_SUMMARY", dir.join("summary"))
            .env("SHA", "0000")
            .env("EVENT", "workflow_run")
            .env("RUN_BRANCH", "main")
            .env("REF_NAME", "main")
            .env("REF_TYPE", "branch")
            .env("CHOSEN", "")
            .env("PUBLISH", "")
            .env("READY", "true");
        for (name, value) in set {
            bash.env(name, value);
        }
        let (done, said) = run(&mut bash);
        let written = fs::read_to_string(dir.join("output")).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        if done { Ok(written) } else { Err(said) }
    }

    /// The release workflow starts by itself on `main`. A package whose
    /// changelog has no dated section for its version is never tagged,
    /// released or published by it, neither by itself nor by hand.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_workflow_releases_nothing_without_a_dated_section() {
        let tags = [
            "rust-v0.2.0",
            "c-v0.2.0",
            "java-v0.2.0",
            "python-v0.2.0",
            "bindings/go/v0.2.0",
        ];
        let others = "rust 0.2.0 rust-v0.2.0 ready\nc 0.2.0 c-v0.2.0 ready\n\
                      java 0.2.0 java-v0.2.0 ready\npython 0.2.0 python-v0.2.0 ready\n\
                      go 0.2.0 bindings/go/v0.2.0 ready\n";
        let nothing = "build=[]\nrelease=[]\npublish=false\n";
        let unreleased = format!("{others}probe 0.1.0 probe-v0.1.0 unreleased\n");

        // By itself, on a push to main: nothing, never released or not.
        let found = decide(&unreleased, &tags, &[]).unwrap();
        assert!(found.starts_with(nothing), "{found}");
        let before = [&tags[..], &["probe-v0.0.9"]].concat();
        let found = decide(&unreleased, &before, &[]).unwrap();
        assert!(found.starts_with(nothing), "{found}");
        // The workflow is that of main, and the tree may be older: a hotfix
        // branch cut from a tag whose xtask gave no state. It is released.
        let older = others.replace(" ready", "");
        let older = older.replace("c 0.2.0 c-v0.2.0", "c 0.2.1 c-v0.2.1");
        let hotfix = [("RUN_BRANCH", "hotfix/c-0.2.1")];
        let found = decide(&older, &tags, &hotfix).unwrap();
        assert!(
            found.starts_with("build=[\"c\"]\nrelease=[\"c\"]\npublish=true\n"),
            "{found}"
        );

        // By hand, with publish: all of them leaves it out, and the package
        // by its name is an error.
        let publish = [("EVENT", "workflow_dispatch"), ("PUBLISH", "true")];
        let all = [&publish[..], &[("CHOSEN", "all")]].concat();
        let found = decide(&unreleased, &tags, &all).unwrap();
        assert!(found.contains("\nrelease=[]\npublish=false\n"), "{found}");
        let probe = [&publish[..], &[("CHOSEN", "probe")]].concat();
        let error = decide(&unreleased, &tags, &probe).unwrap_err();
        assert!(error.contains("no section with a date"), "{error}");

        // A dry run builds it, and releases nothing.
        let dry = [
            ("EVENT", "workflow_dispatch"),
            ("PUBLISH", "false"),
            ("CHOSEN", "probe"),
        ];
        let found = decide(&unreleased, &tags, &dry).unwrap();
        assert!(
            found.starts_with("build=[\"probe\",\"c\"]\nrelease=[]\npublish=false\n"),
            "{found}"
        );

        // With its section, and never released: not by itself, but by hand.
        let ready = format!("{others}probe 0.1.0 probe-v0.1.0 ready\n");
        let found = decide(&ready, &tags, &[]).unwrap();
        assert!(found.starts_with(nothing), "{found}");
        let found = decide(&ready, &tags, &probe).unwrap();
        assert!(
            found.contains("\nrelease=[\"probe\"]\npublish=true\n"),
            "{found}"
        );
        // From then on, by itself, as the others.
        let found = decide(&ready, &before, &[]).unwrap();
        assert!(
            found.contains("\nrelease=[\"probe\"]\npublish=true\n"),
            "{found}"
        );
        let next = ready.replace("rust 0.2.0 rust-v0.2.0", "rust 0.3.0 rust-v0.3.0");
        let found = decide(&next, &before, &[]).unwrap();
        assert!(
            found.contains("\nrelease=[\"rust\",\"probe\"]\npublish=true\n"),
            "{found}"
        );

        // A change of one that nobody gathered: none is released, for the
        // others would be without it. Of a package that is not new, it waits.
        let waiting = next.replace("rust-v0.3.0 ready", "rust-v0.3.0 ungathered");
        assert!(decide(&waiting, &before, &[]).unwrap().starts_with(nothing));
        assert!(
            decide(&waiting, &before, &all)
                .unwrap()
                .contains("\nrelease=[]\npublish=false\n")
        );
        let rust = [&publish[..], &[("CHOSEN", "rust")]].concat();
        let error = decide(&waiting, &before, &rust).unwrap_err();
        assert!(error.contains("changelog gather"), "{error}");
        let waiting = ready.replace("go/v0.2.0 ready", "go/v0.2.0 ungathered");
        let found = decide(&waiting, &before, &[]).unwrap();
        assert!(found.contains("\nrelease=[\"probe\"]\n"), "{found}");
    }

    /// A run that was cut after a tag of its commit, before the release says
    /// that it has the package, does it again; and no other run does.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_workflow_ends_what_a_cut_run_tagged() {
        let lines = "c 0.2.1 c-v0.2.1 ready\n";
        let tags = ["c-v0.2.0", "c-v0.2.1"];
        let here = "$(git rev-parse HEAD)";
        let by_itself = |sha, listed| {
            let set = [("SHA", sha), ("LISTED", listed)];
            decide(lines, &tags, &set).unwrap()
        };
        assert!(by_itself(here, "").contains("\nrelease=[\"c\"]\n"));
        let listed = "[SHA256SUMS](https://x/v0.2.1/SHA256SUMS-c-0.2.1)";
        assert!(by_itself(here, listed).contains("\nrelease=[]\n"));
        assert!(by_itself("0000", "").contains("\nrelease=[]\n"));
    }

    /// `package=crates` publishes each crate from its own tag, whatever
    /// changed since, and builds nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_workflow_publishes_the_crates_that_are_tagged() {
        let lines = "rust 0.4.1 rust-v0.4.1 ready\nprobe 0.1.0 probe-v0.1.0 ready\n";
        let crates = [
            ("EVENT", "workflow_dispatch"),
            ("PUBLISH", "true"),
            ("CHOSEN", "crates"),
        ];
        let found = decide(lines, &["probe-v0.1.0", "rust-v0.4.1"], &crates).unwrap();
        assert!(
            found.starts_with("build=[]\nrelease=[\"rust\",\"probe\"]\npublish=true\n"),
            "{found}"
        );
        let found = decide(lines, &["probe-v0.1.0"], &crates).unwrap();
        assert!(found.contains("\nrelease=[\"probe\"]\n"), "{found}");
    }

    /// The probe needs the crate at the version beside it.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_workflow_releases_the_probe_after_the_crate() {
        let lines = "rust 1.0.0 rust-v1.0.0 ready\nprobe 1.0.0 probe-v1.0.0 ready\n";
        let alone = [
            ("EVENT", "workflow_dispatch"),
            ("PUBLISH", "true"),
            ("CHOSEN", "probe"),
        ];
        let error = decide(lines, &["rust-v0.4.0"], &alone).unwrap_err();
        assert!(
            error.contains("it needs rust-v1.0.0, which is not released"),
            "{error}"
        );
        let found = decide(lines, &["rust-v1.0.0"], &alone).unwrap();
        assert!(found.contains("\nrelease=[\"probe\"]\n"), "{found}");
        let all = [&alone[..2], &[("CHOSEN", "all")]].concat();
        let found = decide(lines, &[], &all).unwrap();
        assert!(
            found.contains("\nrelease=[\"rust\",\"probe\"]\n"),
            "{found}"
        );
    }

    /// The command line needs three crates at the versions beside it.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_workflow_releases_the_command_line_after_its_crates() {
        let lines = "rust 1.0.0 rust-v1.0.0 ready\nprobe 1.0.0 probe-v1.0.0 ready\n\
                     rust-agility 1.0.0 rust-agility-v1.0.0 ready\ncli 1.0.0 cli-v1.0.0 ready\n";
        let alone = [
            ("EVENT", "workflow_dispatch"),
            ("PUBLISH", "true"),
            ("CHOSEN", "cli"),
        ];
        let crates = ["rust-v1.0.0", "probe-v1.0.0", "rust-agility-v1.0.0"];
        for missing in crates {
            let there: Vec<&str> = crates.into_iter().filter(|tag| *tag != missing).collect();
            let error = decide(lines, &there, &alone).unwrap_err();
            let why = format!("it needs {missing}, which is not released");
            assert!(error.contains(&why), "{error}");
        }
        let found = decide(lines, &crates, &alone).unwrap();
        assert!(found.contains("\nrelease=[\"cli\"]\n"), "{found}");
        let all = [&alone[..2], &[("CHOSEN", "all")]].concat();
        let found = decide(lines, &[], &all).unwrap();
        assert!(
            found.contains("\nrelease=[\"rust\",\"probe\",\"rust-agility\",\"cli\"]\n"),
            "{found}"
        );
    }

    /// A package of crypto-agility is not released before the version of the
    /// core it asks for, and its wheels are built with all they need.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_workflow_releases_crypto_agility_after_the_core() {
        let lines = "c 1.0.0 c-v1.0.0 ready\npython 1.0.0 python-v1.0.0 ready\n\
                     python-agility 1.0.0 python-agility-v1.0.0 ready\n";
        let alone = [
            ("EVENT", "workflow_dispatch"),
            ("PUBLISH", "true"),
            ("CHOSEN", "python-agility"),
        ];
        let error = decide(lines, &["python-v0.4.0"], &alone).unwrap_err();
        assert!(
            error.contains("it needs python-v1.0.0, which is not released"),
            "{error}"
        );
        let found = decide(lines, &["python-v1.0.0"], &alone).unwrap();
        assert!(
            found.starts_with(
                "build=[\"python-agility\",\"python\",\"c-agility\",\"c\"]\n\
                 release=[\"python-agility\"]\npublish=true\n"
            ),
            "{found}"
        );
        // In the same run, the core's first.
        let all = [&alone[..2], &[("CHOSEN", "all")]].concat();
        let found = decide(lines, &[], &all).unwrap();
        assert!(
            found.contains("\nrelease=[\"c\",\"python\",\"python-agility\"]\n"),
            "{found}"
        );
    }

    /// A version that does not follow the ones released is not released,
    /// neither by itself nor by hand.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_workflow_asks_for_the_order_of_the_versions() {
        let lines = "c 0.2.1 c-v0.2.1 ready\n";
        let itself = [("RUN_BRANCH", "hotfix/c-0.2.1")];
        let by_hand = [
            ("EVENT", "workflow_dispatch"),
            ("PUBLISH", "true"),
            ("CHOSEN", "c"),
            ("REF_NAME", "hotfix/c-0.2.1"),
        ];
        // A release of 0.2 to fix, though 0.4 is out.
        for set in [&itself[..], &by_hand[..]] {
            let found = decide(lines, &["c-v0.2.0", "c-v0.4.0"], set).unwrap();
            assert!(found.contains("\nrelease=[\"c\"]\n"), "{found}");
        }
        for (tags, why) in [
            (&["c-v0.4.0"][..], "there is no release of 0.2 to fix"),
            (&["c-v0.2.0", "c-v0.2.2"][..], "it is not above 0.2.2"),
        ] {
            let found = decide(lines, tags, &itself).unwrap();
            assert!(found.contains("\nrelease=[]\n"), "{found}");
            let error = decide(lines, tags, &by_hand).unwrap_err();
            assert!(error.contains(why), "{error}");
        }
        // From main, above the last one of all; and never from a tag.
        let from_main = [&by_hand[..3], &[("REF_NAME", "main")]].concat();
        let error = decide(lines, &["c-v0.2.0", "c-v0.4.0"], &from_main).unwrap_err();
        assert!(
            error.contains("not above the last release, 0.4.0"),
            "{error}"
        );
        let from_tag = [&by_hand[..], &[("REF_TYPE", "tag")]].concat();
        assert!(decide(lines, &["c-v0.2.0"], &from_tag).is_err());
    }

    #[test]
    fn the_version_of_the_java_binding_is_read_where_it_is_needed() {
        let pom = "<artifactId>kmipkit-agility</artifactId><version>0.1.0</version>\
                   <artifactId>kmipkit</artifactId>\n<version>0.4.0</version>";
        assert_eq!(pom_version(pom, "kmipkit").as_deref(), Some("0.4.0"));
        let own = pom_version(pom, "kmipkit-agility");
        assert_eq!(own.as_deref(), Some("0.1.0"));
    }

    /// Every jar of this repository that a pom needs is in `NEED_JAR`.
    #[test]
    fn every_jar_a_pom_needs_is_checked() {
        for (_, file, _) in &NEED_JAR {
            let pom = fs::read_to_string(root().join(file)).unwrap();
            let needed = pom.split("<dependency>").skip(1).filter_map(|one| {
                one.contains("<groupId>io.github.kmipkit</groupId>")
                    .then(|| {
                        one.split_once("<artifactId>")?
                            .1
                            .split_once("</artifactId>")
                    })?
            });
            for (artifact, _) in needed {
                let known = |(_, its, jar): &(&str, &str, &str)| its == file && *jar == artifact;
                assert!(NEED_JAR.iter().any(known), "{file}: {artifact}");
            }
        }
    }

    /// Every package of `PACKAGES` is in each list of the release workflow.
    #[test]
    fn the_workflow_knows_every_package() {
        let workflow = fs::read_to_string(root().join(".github/workflows/release.yml")).unwrap();
        let names = PACKAGES.map(|package| package.name);
        // `crates` after the packages: the crates to crates.io again.
        assert!(workflow.contains(&format!("options: [all, {}, crates]", names.join(", "))));
        let loops = workflow
            .lines()
            .filter(|line| line.trim_start().starts_with("for package in "))
            .inspect(|line| {
                let listed = format!("for package in {}; do", names.join(" "));
                assert_eq!(line.trim(), listed);
            })
            .count();
        assert_eq!(loops, 1);
    }

    /// An SBOM that holds what `sboms` says of it.
    fn an_sbom(covers: &str) -> &'static str {
        if covers.contains(NOTHING) {
            r#"{ "bomFormat" : "CycloneDX", "components": [ ] }"#
        } else if covers.contains(BUILT_IN) {
            r#"{ "bomFormat": "CycloneDX", "components": [{ "name" : "openssl-src" }] }"#
        } else {
            r#"{ "bomFormat": "CycloneDX", "components": [{ "name": "kmipkit" }] }"#
        }
    }

    /// Every package has its SBOMs, and none is released without them, with
    /// one too many, or with one that is not what `sboms` says.
    #[test]
    fn every_package_has_its_sboms() {
        for package in &PACKAGES {
            let all = sboms(package.name);
            let names: Vec<String> = all
                .iter()
                .map(|(base, suffix, _)| format!("{base}-1.2.3{suffix}.cdx.json"))
                .collect();
            let mut files: Vec<&str> = names.iter().map(String::as_str).collect();
            files.push("SHA256SUMS");
            let found = check_sboms(package, "1.2.3", &files).unwrap();
            assert_eq!(found.len(), all.len(), "{}", package.name);
            for (name, covers) in &found {
                holds(name, an_sbom(covers), covers).unwrap();
                assert!(holds(name, "{}", covers).is_err());
            }
            // Without one of them, or with one nobody knows.
            for (at, name) in names.iter().enumerate() {
                let mut fewer = files.clone();
                fewer.remove(at);
                let without = check_sboms(package, "1.2.3", &fewer);
                assert_eq!(without.is_ok(), name.starts_with(GO_OTEL), "{name}");
            }
            let more = [&files[..], &["other-1.2.3.cdx.json"]].concat();
            assert!(check_sboms(package, "1.2.3", &more).is_err());
            assert!(check_sboms(package, "1.2.3", &["SHA256SUMS"]).is_err());
        }
        // The C library inside has its own version; the package has not.
        let [c, java] = ["c", "java"].map(|name| PACKAGES.iter().find(|p| p.name == name).unwrap());
        let library = [
            "kmipkit_c-1.0.0-system-openssl.cdx.json",
            "kmipkit_c-1.0.0-vendored-openssl.cdx.json",
        ];
        assert!(check_sboms(c, "1.2.3", &library).is_err());
        for (own, right) in [
            ("kmipkit-1.2.3.cdx.json", true),
            ("kmipkit-1.0.0.cdx.json", false),
        ] {
            let files = [&library[..], &[own]].concat();
            assert_eq!(check_sboms(java, "1.2.3", &files).is_ok(), right);
        }
        // The words of `sboms` against what the SBOM has.
        let [system, built_in, nothing] = [SYSTEM, BUILT_IN, NOTHING];
        assert!(holds("x", an_sbom(built_in), system).is_err());
        assert!(holds("x", an_sbom(system), built_in).is_err());
        assert!(holds("x", an_sbom(system), nothing).is_err());
        assert!(holds("x", an_sbom(nothing), "The package").is_err());
    }

    /// The scripts of the release workflow that write the SBOMs of the
    /// packages and gather the files, run for every package, and then the
    /// steps of the release, with a `gh` that only writes what it is asked.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_workflow_gathers_the_files_of_every_package_and_releases_them() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        let dir = tree("0.0.0", "");
        let version = |name: &str| {
            if name.starts_with("c") {
                "1.0.0"
            } else {
                "1.2.3"
            }
        };
        let build = PACKAGES.map(|p| format!("\"{}\"", p.name)).join(",");
        let versions = PACKAGES
            .map(|p| format!("\"{}\":\"{}\"", p.name, version(p.name)))
            .join(",");
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        // `jq -r --arg p <package> '.[$p]'`, which not every machine has.
        let jq = "#!/bin/sh\nexec python3 -c 'import json, sys; \
                  print(json.load(sys.stdin)[sys.argv[1]])' \"$4\"\n";
        for (name, text) in [("cargo", "#!/bin/sh\n"), ("jq", jq)] {
            fs::write(bin.join(name), text).unwrap();
            fs::set_permissions(bin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::create_dir_all(dir.join("bindings/go/otel")).unwrap();
        fs::copy(
            root().join("bindings/go/otel/go.mod"),
            dir.join("bindings/go/otel/go.mod"),
        )
        .unwrap();
        let run = |script: &str| {
            let output = Command::new("bash")
                .args(["-e", "-c", script])
                .current_dir(&dir)
                .env(
                    "PATH",
                    format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
                )
                .env("BUILD", format!("[{build}]"))
                .env("PACKAGES", format!("[{build}]"))
                .env("VERSIONS", format!("{{{versions},\"go/otel\":\"1.2.3\"}}"))
                .env("GITHUB_REPOSITORY", "o/r")
                .output()
                .unwrap();
            (
                output.status.success(),
                String::from_utf8_lossy(&output.stderr).to_string(),
            )
        };
        let (done, said) = run(&script("package-sbom", "SBOM"));
        assert!(done, "{said}");
        let artifacts = dir.join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        fs::rename(dir.join("out"), artifacts.join("release-package-sbom")).unwrap();
        for package in &PACKAGES {
            // The files of the other jobs: cargo's and Maven's SBOMs.
            let job = match package.name {
                "c" | "c-agility" => "release-c-sbom",
                _ => "release-other",
            };
            let to = artifacts.join(job).join(package.name);
            fs::create_dir_all(&to).unwrap();
            fs::write(to.join("package.zip"), "").unwrap();
            if artifacts
                .join("release-package-sbom")
                .join(package.name)
                .exists()
            {
                continue;
            }
            for (base, suffix, covers) in sboms(package.name) {
                if !base.starts_with("kmipkit_") || job == "release-c-sbom" {
                    let name = format!("{base}-{}{suffix}.cdx.json", version(package.name));
                    fs::write(to.join(name), an_sbom(&covers)).unwrap();
                }
            }
        }
        let gather = script("files", "Gather the files");
        let (done, said) = run(&gather);
        assert!(done, "{said}");
        for package in &PACKAGES {
            let files = dir.join("files").join(package.name);
            let names: Vec<String> = fs::read_dir(&files)
                .unwrap()
                .map(|file| file.unwrap().file_name().into_string().unwrap())
                .collect();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let found = check_sboms(package, version(package.name), &names).unwrap();
            assert_eq!(found.len(), sboms(package.name).len(), "{}", package.name);
            for (name, covers) in &found {
                holds(name, &fs::read_to_string(files.join(name)).unwrap(), covers).unwrap();
            }
            // As `cargo xtask release files` leaves them.
            let its = version(package.name);
            let to = files.display().to_string();
            let arguments = ["files", package.name, its, &to].map(String::from);
            crate::one_release::run(&dir, &arguments).unwrap();
            let sums = format!("SHA256SUMS-{}-{its}", package.name);
            let sums = fs::read_to_string(files.join(sums)).unwrap();
            let listed =
                |file: &str| sums.contains(&format!("  sbom-{}-{its}-{file}\n", package.name));
            assert!(found.iter().all(|(name, _)| listed(name)), "{sums}");
            assert!(sums.contains(&format!("  kmipkit-{}-{its}-package.zip\n", package.name)));
        }

        // The steps of a plan, by the job `publish`; and one that fails
        // stops what is after it.
        let steps = "create\tv1.4.0\tKMIPKit 1.4.0\n\
                     upload\tv1.4.0\tfiles/c/a#c 1.4.0: a\tfiles/c/b#c 1.4.0: b\n\
                     replace\tv1.4.0\tfiles/c/sums#c 1.4.0: sums\n\
                     tag\tbindings/go/v1.4.0\npublish\tv1.4.0\ttrue\nedit\tv1.4.0\n";
        fs::create_dir_all(dir.join("plan")).unwrap();
        fs::write(dir.join("plan/steps.tsv"), steps).unwrap();
        fs::write(dir.join("plan/summary.md"), "").unwrap();
        fs::write(dir.join("plan/outputs"), "released=[\"c\"]\n").unwrap();
        for (fails, lines) in [("nothing", 6), ("upload", 2), ("api", 4)] {
            let gh = format!(
                "#!/bin/bash\nprintf '%s|' \"$@\" >> asked\necho >> asked\n\
                 [ \"$1\" != {fails} ] && [ \"$2\" != {fails} ]\n"
            );
            fs::write(bin.join("gh"), gh).unwrap();
            fs::set_permissions(bin.join("gh"), fs::Permissions::from_mode(0o755)).unwrap();
            for file in ["asked", "output", "summary"] {
                fs::write(dir.join(file), "").unwrap();
            }
            let job = "export GH_REPO=o/r SHA=0000 RELEASE='[]' VERSIONS='{}' TAGGED= \
                       GITHUB_OUTPUT=output GITHUB_STEP_SUMMARY=summary\n";
            let (done, said) = run(&format!("{job}{}", script("publish", "Tag and release")));
            assert_eq!(done, fails == "nothing", "{said}");
            let asked = fs::read_to_string(dir.join("asked")).unwrap();
            assert_eq!(asked.lines().count(), lines, "{asked}");
            assert!(
                asked
                    .contains("release|upload|v1.4.0|files/c/a#c 1.4.0: a|files/c/b#c 1.4.0: b|\n")
            );
            if done {
                assert!(asked.contains(
                    "api|repos/o/r/git/refs|-f|ref=refs/tags/bindings/go/v1.4.0|-f|sha=0000|\n"
                ));
                assert!(
                    asked.contains("release|upload|v1.4.0|--clobber|files/c/sums#c 1.4.0: sums|\n")
                );
                assert!(asked.contains("|--draft=false|--latest=true|"), "{asked}");
            }
            // No registry gets anything of a release that is not whole.
            let written = fs::read_to_string(dir.join("output")).unwrap();
            assert_eq!(written.is_empty(), !done);
        }
        // An SBOM that `release files` does not find stops the run.
        fs::write(bin.join("cargo"), "#!/bin/sh\nexit 1\n").unwrap();
        assert!(!run(&gather).0);
        fs::remove_dir_all(dir).unwrap();
    }

    /// What depends on a package asks for the version next to it: an older
    /// one is a problem, for each way a manifest says it.
    #[test]
    fn what_needs_a_package_asks_for_the_one_next_to_it() {
        let dir = tree("0.3.0", "# Changelog\n\n## [Unreleased]\n");
        for needed in ["0.2.0", "0.3.0"] {
            for (name, file, prefix) in &ALSO[..2] {
                assert_eq!((*name, *prefix), ("rust", CRATE_NEEDS));
                let manifest = dir.join(file);
                fs::create_dir_all(manifest.parent().unwrap()).unwrap();
                fs::write(manifest, format!("{CRATE_NEEDS}\"{needed}\" }}\n")).unwrap();
                let said = format!("{file}: the version of rust is 0.2.0, and the package's is");
                let wrong = problems(&dir).iter().any(|p| p.starts_with(&said));
                assert_eq!(wrong, needed == "0.2.0", "{file}");
            }
        }
        // What the Python package of crypto-agility says its version is.
        let file = "bindings/python-agility/src/kmipkit_agility/__init__.py";
        fs::create_dir_all(dir.join(file).parent().unwrap()).unwrap();
        let manifest = dir.join("bindings/python-agility/pyproject.toml");
        fs::write(manifest, "[project]\nversion = \"0.3.0\"\n").unwrap();
        for (says, wrong) in [("0.2.0", true), ("0.3.0", false)] {
            fs::write(dir.join(file), format!("__version__ = \"{says}\"\n")).unwrap();
            let said = format!("{file}: the version of python-agility is 0.2.0");
            assert_eq!(problems(&dir).iter().any(|p| p.starts_with(&said)), wrong);
        }
        // The jars a pom needs.
        let own = "<artifactId>kmipkit-agility</artifactId>\n  <version>0.3.0</version>\n";
        let manifest = dir.join("bindings/java-agility/pom.xml");
        fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        fs::write(manifest, own).unwrap();
        let file = "verifications/runners/java/pom.xml";
        fs::create_dir_all(dir.join(file).parent().unwrap()).unwrap();
        for (says, wrong) in [("0.2.0", true), ("0.3.0", false)] {
            fs::write(dir.join(file), own.replace("0.3.0", says)).unwrap();
            let said = format!("{file}: the version of java-agility is 0.2.0");
            assert_eq!(problems(&dir).iter().any(|p| p.starts_with(&said)), wrong);
        }
        fs::remove_dir_all(dir).unwrap();
        for (line, prefix) in [
            ("dependencies = [\"kmipkit>=1.2.3\"]", ALSO[2].2),
            ("set(KMIPKIT_CPP_NEEDED 1.2.3)", ALSO[3].2),
            ("\tgithub.com/garaguv/KMIPKit/bindings/go v1.2.3", GO_NEEDS),
        ] {
            assert_eq!(from_line(line, prefix).as_deref(), Some("1.2.3"), "{line}");
        }
    }

    /// A tree with the crate's manifest and changelog, as `check_branch`
    /// reads them.
    fn tree(version: &str, changelog: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "xtask-branch-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        // Only this test's: what an earlier process with this number left
        // goes, and a directory of somebody else is an error.
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        fs::create_dir_all(dir.join("crates/kmipkit")).unwrap();
        fs::write(
            dir.join("crates/kmipkit/Cargo.toml"),
            format!("[package]\nname = \"kmipkit\"\nversion = \"{version}\"\n"),
        )
        .unwrap();
        fs::write(dir.join("crates/kmipkit/CHANGELOG.md"), changelog).unwrap();
        dir
    }

    #[test]
    fn a_release_branch_is_its_release_once_bumped() {
        let bumped = tree(
            "0.2.0",
            "# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2027-01-04\n\n### Added\n- a\n",
        );
        assert_eq!(
            check_branch(&bumped, "release/rust-0.2.0"),
            Ok("release rust 0.2.0".to_string())
        );
        // Not bumped yet: the release is still being stabilised.
        assert_eq!(
            check_branch(&bumped, "release/rust-0.3.0"),
            Ok("release rust 0.3.0".to_string())
        );
        // Past the name.
        let error = check_branch(&bumped, "release/rust-0.1.0").unwrap_err();
        assert!(
            error.contains("crates/kmipkit/Cargo.toml says rust 0.2.0, past 0.1.0"),
            "{error}"
        );
        // Bumped, but the changelog has no section with a date for it.
        let unsectioned = tree(
            "0.2.1",
            "# Changelog\n\n## [Unreleased]\n\n## [0.2.1]\n\n- b\n",
        );
        let error = check_branch(&unsectioned, "hotfix/rust-0.2.1").unwrap_err();
        assert!(error.contains("no section `## [0.2.1]"), "{error}");
        // At its version, with a change that nobody gathered.
        fs::create_dir_all(bumped.join(changelog::CHANGES)).unwrap();
        let waiting = bumped.join(changelog::CHANGES).join("a.md");
        fs::write(&waiting, "Fixed: rust\n\n- a\n").unwrap();
        let error = check_branch(&bumped, "release/rust-0.2.0").unwrap_err();
        assert!(error.contains("changelog gather"), "{error}");
        assert!(check_branch(&bumped, "release/rust-0.3.0").is_ok());
        fs::write(&waiting, "Fixed: go\n\n- a\n").unwrap();
        assert!(check_branch(&bumped, "release/rust-0.2.0").is_ok());
        // A hotfix cut from the tag of 0.2.0 and not bumped yet.
        assert_eq!(
            check_branch(&bumped, "hotfix/rust-0.2.1"),
            Ok("hotfix rust 0.2.1".to_string())
        );
        // Other names release nothing by their name; `fix/` is free.
        for name in ["feature/x", "fix/rust-0.1.9", "main", "patch-1"] {
            assert_eq!(check_branch(&unsectioned, name), Ok("none".to_string()));
        }
        // A 0.10.0 is after a 0.9.0: numbers, not text.
        let ten = tree("0.10.0", "# Changelog\n\n## [Unreleased]\n");
        assert!(check_branch(&ten, "release/rust-0.9.0").is_err());
        assert!(check_branch(&ten, "release/rust-0.10.1").is_ok());
        // A name out of form is refused (crate::branches has every case).
        assert!(check_branch(&bumped, "release/rust-0.2").is_err());
        assert!(check_branch(&bumped, "hotfix/c-0.2.0").is_err());
        fs::remove_dir_all(bumped).unwrap();
        fs::remove_dir_all(unsectioned).unwrap();
        fs::remove_dir_all(ten).unwrap();
    }

    #[test]
    fn a_release_of_several_packages_asks_the_changelog_of_each() {
        // The repository today: every package has what `check` asks.
        assert_eq!(
            check_branch(&root(), "release/kmip-3.1"),
            Ok("coordinated".to_string())
        );
        // A tree where the crate is at 0.2.1, released before (it has a
        // section for 0.2.0), and has no section for 0.2.1.
        let unsectioned = tree(
            "0.2.1",
            "# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2027-01-04\n\n- a\n",
        );
        let error = check_branch(&unsectioned, "release/2027-03").unwrap_err();
        assert!(
            error.contains("releases every package whose version is bumped on it"),
            "{error}"
        );
        assert!(
            error.contains("version 0.2.1 has no section `## [0.2.1] - <date>`"),
            "{error}"
        );
        fs::remove_dir_all(unsectioned).unwrap();
    }

    #[test]
    fn every_package_has_the_licence() {
        assert_eq!(licenses(&root()), Vec::<String>::new());
        let other = tree("0.1.0", "# Changelog\n");
        fs::write(other.join("LICENSE"), "the terms").unwrap();
        fs::write(other.join("crates/kmipkit/LICENSE"), "other terms").unwrap();
        let found = licenses(&other);
        assert_eq!(found.len(), LICENSES.len(), "{found:?}");
        assert!(found[0].contains("not the LICENSE"), "{found:?}");
        fs::remove_dir_all(other).unwrap();
    }

    #[test]
    fn the_branches_of_the_repository_today() {
        // Whatever the versions are, a release branch of each package's
        // next PATCH names it back (not bumped yet: no section asked).
        assert_eq!(check_branch(&root(), "main"), Ok("none".to_string()));
        for package in &PACKAGES {
            let version = package.version(&root()).unwrap();
            let (x, y, z) = numbers(&version).unwrap();
            let next = format!("{x}.{y}.{}", z + 1);
            let name = format!("release/{}-{next}", package.name);
            assert_eq!(
                check_branch(&root(), &name),
                Ok(format!("release {} {next}", package.name))
            );
        }
    }
}
