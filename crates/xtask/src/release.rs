//! What the release workflow (`.github/workflows/release.yml`) asks of the
//! repository, so that it is written once and tested: the version of each
//! published package, the tag it is released under, and the section of its
//! changelog that becomes the notes of the release. `docs/releases.md` is
//! the process; `docs/decisions/0021-versions-and-releases.md` the reasons.
//!
//! - `release versions`: one line per package, `<package> <version> <tag>
//!   <ready|unreleased>`: `ready` once the changelog has the dated section of
//!   the version, without which the workflow releases nothing.
//! - `release notes <package> [--or-unreleased]`: the section of the
//!   package's changelog for its version (with `--or-unreleased`, the
//!   *Unreleased* one if there is none: for a run that publishes nothing).
//! - `release head <package> --repo <owner/name> [--releasing <p,...>]`: what
//!   the notes start with: how to install the package, and the list of the
//!   releases of every package (those of `--releasing`, made in the same
//!   run, at their version; the others at their last tag).
//! - `release sbom <package> <version> --repo <owner/name> <file>...`: the
//!   section *SBOM* of the notes, from the files attached to the release.
//!   It fails if an SBOM is missing, if it knows nothing of one, or if one
//!   does not hold what the section says of it.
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
    // The command line: after `rust` and `rust-agility`, whose crates it needs.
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
const ALSO: [(&str, &str, &str); 20] = [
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
    ("go", "verifications/go/go.mod", GO_NEEDS),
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
    ("java", "verifications/java/pom.xml", "kmipkit"),
    ("java", "bindings/java-spring-boot/pom.xml", "kmipkit"),
    (
        "java-agility",
        "bindings/java-spring-boot/pom.xml",
        "kmipkit-agility",
    ),
    (
        "java-agility",
        "verifications/java/pom.xml",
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
fn from_line(text: &str, prefix: &str) -> Option<String> {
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
        let (file, found) = match self.source {
            Source::Toml(file, table) => {
                let text = read(root, file)?;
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
                let text = read(root, file)?;
                (file, pom_version(&text, artifact))
            }
            Source::Csproj(file) => {
                let text = read(root, file)?;
                let found = text.find("<Version>").and_then(|start| {
                    let open = start + "<Version>".len();
                    let close = text[open..].find("</Version>")?;
                    Some(text[open..open + close].trim().to_string())
                });
                (file, found)
            }
            Source::Cmake(file) => {
                let text = read(root, file)?;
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
            Source::Line(file, prefix) => (file, from_line(&read(root, file)?, prefix)),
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
            if line.starts_with('[') && line.contains("]: ") {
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
    for package in &PACKAGES {
        let version = package.version(root)?;
        let state = if dated(&read(root, package.changelog)?, &version) {
            "ready"
        } else {
            "unreleased"
        };
        let tag = package.tag(&version);
        out.push_str(&format!("{} {version} {tag} {state}\n", package.name));
    }
    Ok(out)
}

/// The notes of the release of `package` at its version.
fn notes(root: &Path, package: &Package, or_unreleased: bool) -> Result<String, String> {
    let version = package.version(root)?;
    let text = read(root, package.changelog)?;
    let all = sections(&text);
    if let Some((_, body)) = all.iter().find(|(name, _)| *name == version) {
        return Ok(format!("{body}\n"));
    }
    if or_unreleased && let Some((_, body)) = all.iter().find(|(name, _)| name == "Unreleased") {
        return Ok(format!(
            "(No section for {version} in {}: what is under Unreleased.)\n\n{body}\n",
            package.changelog
        ));
    }
    Err(format!(
        "{}: no section `## [{version}] - <date>`; the version of a release is moved \
         there from Unreleased (docs/releases.md)",
        package.changelog
    ))
}

/// The list of packages in the notes, in order: the libraries, by language.
const LIBRARIES: [(&str, &[&str]); 8] = [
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
const OTHERS: [(&str, &[&str]); 3] = [
    ("CLI", &["cli", "probe"]),
    ("IDE plugins", &["vscode", "jetbrains"]),
    ("Integrations", &["pkcs11", "kubernetes", "terraform"]),
];

/// Where a package's version is published, and how to install it, for the
/// head of release notes. `repo` is `owner/name` on GitHub.
struct Install {
    /// Its name in the list of packages.
    name: &'static str,
    /// The registry's page of the version, or none (C: the GitHub release).
    registry: Option<(&'static str, String)>,
    /// The guide that says how to install it, from the root.
    guide: &'static str,
}

fn install(package: &str, version: &str, repo: &str) -> Install {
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

/// The release of each package to link from the notes of `package`'s:
/// the one made with it (named in `releasing`, or its version already
/// tagged), else the last one tagged, or none; of `package` itself, the one
/// the notes are of. `known` has each package with its version and its tags,
/// oldest first. Gives the packages,
/// and the C library's release that Java and Go load, linked alike (whoever
/// asks leaves that one out if its interface is another, `same_interface`).
fn linked_releases(
    package: &str,
    known: &[(&'static str, String, Vec<String>)],
    releasing: &[String],
) -> (Vec<(&'static str, Option<String>)>, Option<String>) {
    let mut packages = Vec::new();
    let mut c = None;
    for (name, current, tags) in known {
        let made = releasing.iter().any(|r| r == name) || tags.contains(current);
        let linked = if made || *name == package {
            Some(current.clone())
        } else {
            tags.last().cloned()
        };
        if *name == "c" {
            c.clone_from(&linked);
        }
        packages.push((*name, linked));
    }
    (packages, c)
}

/// Whether the C library released under `tag` has the interface of this
/// tree, which `file` says: an older one of another ABI does not load, and
/// one of the same ABI may lack a function the binding calls.
fn same_interface(root: &Path, tag: &str, file: &str) -> bool {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["show", &format!("{tag}:{file}")])
        .output();
    match (output, fs::read(root.join(file))) {
        (Ok(output), Ok(here)) => output.status.success() && output.stdout == here,
        _ => false,
    }
}

/// The head of the notes of the release of `package` at `version`: how to
/// install it, and where the release of every package is. `packages` has each
/// with the version of its release to link (the one made with this one, or the
/// last), or none if it has none; `c` is the C
/// library's release that Java and Go load (and the sdist of Python
/// builds against); `c_agility` is that of the C library of crypto-agility,
/// which its bindings load too; and then the binary interface of each.
fn head(
    package: &str,
    version: &str,
    packages: &[(&str, Option<String>)],
    c: Option<&str>,
    c_agility: Option<&str>,
    [abi, agility_abi]: [&str; 2],
    repo: &str,
) -> String {
    let releases = format!("https://github.com/{repo}/releases");
    let tag = PACKAGES
        .iter()
        .find(|p| p.name == package)
        .expect("a package of PACKAGES")
        .tag(version);
    let blob = |path: &str| format!("https://github.com/{repo}/blob/{tag}/{path}");
    let this = install(package, version, repo);
    let archives = |prefix: &str, library: &str, version: Option<&str>, guide: &str| {
        let Some(version) = version else {
            return format!("a build of it from the source ({guide})");
        };
        let tag = format!("{prefix}{version}");
        let link = |label: &str, platform: &str, ext: &str| {
            format!("[{label}]({releases}/download/{tag}/{library}-{version}-{platform}.{ext})")
        };
        format!(
            "the archive of your platform from the release [{tag}]({releases}/tag/{tag}): \
             {}, {}, {}, {}, {}",
            link("Linux x86_64", "linux-x86_64", "tar.gz"),
            link("Linux aarch64", "linux-aarch64", "tar.gz"),
            link("macOS arm64", "macos-arm64", "tar.gz"),
            link("macOS x86_64", "macos-x86_64", "tar.gz"),
            link("Windows x86_64", "windows-x86_64", "zip"),
        )
    };
    let c_archives = archives("c-v", "kmipkit_c", c, "docs/c/building.md");
    // What the bindings of crypto-agility load: the two libraries.
    let both_libraries = format!(
        "`kmipkit_c` of ABI {abi}, {c_archives}; and `kmipkit_agility_c` of ABI {agility_abi}, {}",
        archives(
            "c-agility-v",
            "kmipkit_agility_c",
            c_agility,
            "docs/c/agility.md"
        )
    );
    let mut out = String::from("## Install\n\n");
    match package {
        "rust" => out.push_str(&format!(
            "```bash\ncargo add kmipkit@{version}\n```\n\nNeeds Rust 1.94 or later and OpenSSL 3 \
             with its headers.\n"
        )),
        "c" => out.push_str(&format!(
            "Download the archive of your platform below, `kmipkit_c-{version}-<platform>.tar.gz` \
             (`linux-x86_64`, `linux-aarch64`, `macos-arm64`, `macos-x86_64`) or \
             `kmipkit_c-{version}-windows-x86_64.zip`, and unpack it anywhere: it holds the \
             headers, the shared and static library and a pkg-config file. ABI {abi}.\n"
        )),
        "java" => out.push_str(&format!(
            "```xml\n<dependency>\n  <groupId>io.github.kmipkit</groupId>\n  \
             <artifactId>kmipkit</artifactId>\n  <version>{version}</version>\n</dependency>\n```\n\n\
             The jar carries the C library for Linux, macOS and Windows: nothing else to install. \
             Start Java with `--enable-native-access=ALL-UNNAMED`.\n"
        )),
        "csharp" => out.push_str(&format!(
            "```bash\ndotnet add package KmipKit --version {version}\n```\n\n\
             The package carries the C library for Linux, macOS and Windows: nothing else to \
             install.\n"
        )),
        "cpp" => out.push_str(&format!(
            "Download `kmipkit-cpp-{version}.tar.gz` below (CMake 3.21+ source package with \
             `find_package(kmipkit-cpp)` and `pkg-config` support), build and install it with \
             CMake against `kmipkit_c` of ABI {abi}, {c_archives}.\n"
        )),
        "python" => out.push_str(&format!(
            "```bash\npip install kmipkit=={version}\n```\n\nThe wheels (Linux, macOS, Windows) \
             carry the C library: nothing else to install.\n"
        )),
        "node" => out.push_str(&format!(
            "```bash\nnpm install kmipkit@{version}\n```\n\nThe package carries the C library for \
             Linux, macOS and Windows: nothing else to install, and nothing is compiled. Needs \
             Node.js 22.13 or later.\n"
        )),
        "probe" => out.push_str(&format!(
            "Download the program of your platform below, \
             `kmipkit-probe-{version}-<platform>.tar.gz` (`linux-x86_64`, `linux-aarch64`, \
             `macos-arm64`, `macos-x86_64`) or `kmipkit-probe-{version}-windows-x86_64.zip`, \
             and run it from anywhere. Or, with Rust 1.94 or later and OpenSSL 3 with its \
             headers:\n\n```bash\ncargo install --locked kmipkit-probe@{version}\n```\n\n\
             The same command comes with KMIPKit in Python, Java, Go and Node.js.\n"
        )),
        "vscode" => out.push_str(&format!(
            "Download `kmipkit-{version}.vsix` below and install it: `code --install-extension \
             kmipkit-{version}.vsix` (or *Extensions: Install from VSIX...*). Also on the \
             Visual Studio Marketplace and Open VSX as `kmipkit.kmipkit`, when published there.\n"
        )),
        "jetbrains" => out.push_str(&format!(
            "Download `kmipkit-jetbrains-{version}.zip` below and install it: *Settings | Plugins | \
             Install Plugin from Disk...*. For IntelliJ IDEA, PyCharm, GoLand, Rider, CLion and \
             RustRover 2025.3 and later. Also on the JetBrains Marketplace, when published there.\n"
        )),
        "terraform" => out.push_str(&format!(
            "```terraform\nterraform {{\n  required_providers {{\n    kmip = {{\n      \
             source  = \"kmipkit/kmip\"\n      version = \"{version}\"\n    }}\n  }}\n}}\n```\n\n\
             For Terraform and OpenTofu 1.11.1 and later. `terraform init` downloads it from the \
             registry, when published there; without it, put the zip of your platform below, \
             `terraform-provider-kmip_{version}_<platform>.zip` (`linux_amd64`, `linux_arm64`, \
             `darwin_arm64`, `darwin_amd64`, `windows_amd64`), in a filesystem mirror. The \
             program carries the C library and OpenSSL: nothing else to install.\n"
        )),
        "kubernetes" => {
            let files = format!("https://github.com/{repo}/releases/download/kubernetes-v{version}");
            out.push_str(&format!(
                "```sh\nkubectl apply -f {files}/crds.yaml\n\
                 kubectl apply -f {files}/operator.yaml      # keys and Secrets, declared\n\
                 kubectl apply -f {files}/csi-provider.yaml  # files in a pod\n```\n\n\
                 The image is `ghcr.io/garaguv/kmipkit-kubernetes:{version}`, for amd64 and \
                 arm64, and these files name it by its digest. For a cluster without Internet it \
                 is below too, `kmipkit-kubernetes-{version}-image.tar`. The operator reads no \
                 Secret until it is let into a namespace.\n"
            ));
        }
        "pkcs11" => out.push_str(&format!(
            "Download the module of your platform below, \
             `kmipkit-pkcs11-{version}-<platform>.tar.gz` (`linux-x86_64`, `linux-aarch64`, \
             `macos-arm64`, `macos-x86_64`; `windows-x86_64` is a `.zip`), and give its path to \
             the program that is to use it: `pkcs11-tool --module \
             ./libkmipkit_pkcs11.so --list-objects`. The KMS is that of the configuration file \
             of `kmipkit`, or of the one `KMIP_CONFIG` names. It carries OpenSSL: nothing else \
             to install, but on Windows the Visual C++ runtime.\n"
        )),
        "cli" => out.push_str(&format!(
            "Download the program `kmipkit` of your platform below, \
             `kmipkit-cli-{version}-<platform>.tar.gz` (`linux-x86_64`, `linux-aarch64`, \
             `macos-arm64`, `macos-x86_64`) or `kmipkit-cli-{version}-windows-x86_64.zip`, \
             and run it from anywhere. Or, with Rust 1.94 or later and OpenSSL 3 with its \
             headers:\n\n```bash\ncargo install --locked kmipkit-cli@{version}\n```\n"
        )),
        "rust-agility" => out.push_str(&format!(
            "```bash\ncargo add kmipkit-agility@{version}\n```\n\nIt brings `kmipkit`. Needs \
             Rust 1.94 or later and OpenSSL 3 with its headers. The central server of policies \
             is a program of the same crate:\n\n```bash\ncargo install --locked \
             kmipkit-agility@{version}\n```\n"
        )),
        "c-agility" => out.push_str(&format!(
            "Download the archive of your platform below, \
             `kmipkit_agility_c-{version}-<platform>.tar.gz` (`linux-x86_64`, `linux-aarch64`, \
             `macos-arm64`, `macos-x86_64`) or `kmipkit_agility_c-{version}-windows-x86_64.zip`, \
             and unpack it anywhere: it holds the header, the shared and static library and a \
             pkg-config file. ABI {agility_abi}. A program links `kmipkit_c` of ABI {abi} too, {c_archives}.\n"
        )),
        "java-agility" => out.push_str(&format!(
            "```xml\n<dependency>\n  <groupId>io.github.kmipkit</groupId>\n  \
             <artifactId>kmipkit-agility</artifactId>\n  <version>{version}</version>\n\
             </dependency>\n```\n\nIt brings the jar `kmipkit`. Both carry their C \
             library for Linux, macOS and Windows: nothing else to install. Start Java with \
             `--enable-native-access=ALL-UNNAMED`.\n"
        )),
        "java-spring-boot" => out.push_str(&format!(
            "```xml\n<dependency>\n  <groupId>io.github.kmipkit</groupId>\n  \
             <artifactId>kmipkit-spring-boot-starter</artifactId>\n  <version>{version}</version>\n\
             </dependency>\n```\n\nFor Spring Boot 4.0 and later. It brings the jar `kmipkit`, \
             and uses `kmipkit-agility` when the program has it.\n"
        )),
        "csharp-aspnetcore" => out.push_str(&format!(
            "```bash\ndotnet add package KmipKit.AspNetCore --version {version}\n```\n\n\
             For ASP.NET Core 8.0 and later. It brings `KmipKit`.\n"
        )),
        "csharp-agility" => out.push_str(&format!(
            "```bash\ndotnet add package KmipKit.Agility --version {version}\n```\n\n\
             It brings `KmipKit`, at exactly the version it was built with. Both carry their C \
             library for Linux, macOS and Windows: nothing else to install.\n"
        )),
        "cpp-agility" => out.push_str(&format!(
            "Download `kmipkit-agility-cpp-{version}.tar.gz` below (CMake 3.21+ source package \
             with `find_package(kmipkit-agility-cpp)` and `pkg-config` support), build and \
             install it with CMake after `kmipkit-cpp`, against {both_libraries}.\n"
        )),
        "python-agility" => out.push_str(&format!(
            "```bash\npip install kmipkit-agility=={version}\n```\n\nIt brings `kmipkit`. The \
             wheels of both (Linux, macOS, Windows) carry their C library: nothing else to \
             install.\n"
        )),
        "go-agility" => out.push_str(&format!(
            "```bash\ngo get github.com/{repo}/bindings/go-agility@v{version}\n```\n\n`go get` \
             fetches the Go code only, with the core's module: they also need {both_libraries}, \
             found through pkg-config.\n"
        )),
        "node-agility" => out.push_str(&format!(
            "```bash\nnpm install kmipkit kmipkit-agility@{version}\n```\n\nIt needs `kmipkit` of \
             the same minor version. Both packages carry their C library for Linux, macOS and \
             Windows: nothing else to install.\n"
        )),
        _ => out.push_str(&format!(
            "```bash\ngo get github.com/{repo}/bindings/go@v{version}\n```\n\n`go get` fetches \
             the Go code only: it also needs `kmipkit_c` of ABI {abi}, {c_archives}, found \
             through pkg-config.\n"
        )),
    }
    out.push_str(&format!(
        "\nThe whole of it: [{}]({}).\n\n## Libraries\n",
        this.guide.split('#').next().unwrap_or(this.guide),
        blob(this.guide)
    ));
    let libraries = LIBRARIES.iter().map(|part| ("###", part));
    for (level, (title, names)) in libraries.chain(OTHERS.iter().map(|part| ("##", part))) {
        out.push_str(&format!(
            "\n{level} {title}\n\n| Package | Release | Registry |\n|---|---|---|\n"
        ));
        for name in *names {
            let Some((_, released)) = packages.iter().find(|(its, _)| its == name) else {
                continue;
            };
            let its = install(name, released.as_deref().unwrap_or(""), repo);
            out.push_str(&match released {
                Some(version) => {
                    let package = PACKAGES.iter().find(|p| p.name == *name);
                    let tag = package.expect("a package of PACKAGES").tag(version);
                    let registry = its.registry.map_or_else(
                        || "none: the GitHub release".to_string(),
                        |(registry, url)| format!("[{registry}]({url})"),
                    );
                    format!(
                        "| {} | [{tag}]({releases}/tag/{tag}) | {registry} |\n",
                        its.name
                    )
                }
                None => format!("| {} | not released yet | |\n", its.name),
            });
        }
    }
    out.push_str("\n## What changed\n\n");
    out
}

/// What the section *SBOM* says of an SBOM that has OpenSSL among what is
/// built in, of one that has not, and of one with no components: `holds`
/// looks for these words.
const BUILT_IN: &str = "with OpenSSL built in";
const SYSTEM: &str = "the system's OpenSSL, which is not inside";
const NOTHING: &str = "nothing of others is inside";

/// The SBOMs of a package's release, in the order of its notes: the name
/// before the version, what follows the version, and what it covers. A
/// package with none here cannot be released.
fn sboms(package: &str) -> Vec<(&'static str, &'static str, String)> {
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
        "pkcs11" => vec![("kmipkit-pkcs11", "", program("The module"))],
        "vscode" => vec![("kmipkit", "", plugin)],
        "jetbrains" => vec![("kmipkit-jetbrains", "", plugin)],
        _ => Vec::new(),
    }
}

/// The SBOM of the second Go module, which a hotfix of a line before 1.2
/// does not have.
const GO_OTEL: &str = "kmipkit-go-otel";

/// The section *SBOM* of the notes of a release, from the names of the files
/// attached to it, and each SBOM with what the section says of it. An error
/// if one is missing, or is not known here.
fn sbom_section(
    package: &Package,
    version: &str,
    names: &[&str],
    repo: &str,
) -> Result<(String, Vec<(String, String)>), String> {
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
    let mut out = String::from(
        "## SBOM\n\nThe software bills of materials of this release, attached below (CycloneDX, JSON):\n\n\
         | File | What it covers |\n|---|---|\n",
    );
    for (name, covers) in &found {
        out.push_str(&format!("| `{name}` | {covers}. |\n"));
    }
    out.push_str(&format!(
        "\nHow to check them, as every file of the release: \
         [checking a download](https://github.com/{repo}/blob/{}/docs/releases.md#checking-a-download).\n\n",
        package.tag(version)
    ));
    Ok((out, found))
}

/// Whether the SBOM `text` holds what the section says of it.
fn holds(name: &str, text: &str, covers: &str) -> Result<(), String> {
    let text: String = text.split_whitespace().collect();
    let openssl = text.contains(r#""name":"openssl-src""#);
    let wrong = if !text.contains(r#""bomFormat":"CycloneDX""#) {
        "it is not CycloneDX in JSON"
    } else if covers.contains(BUILT_IN) && !openssl {
        "it has no openssl-src, and the notes say that OpenSSL is built in"
    } else if covers.contains(SYSTEM) && openssl {
        "it has openssl-src, and the notes say that OpenSSL is the system's"
    } else if covers.contains(NOTHING) != text.contains(r#""components":[]"#) {
        "it has no components and the notes do not say so, or the reverse"
    } else {
        return Ok(());
    };
    Err(format!("{name}: {wrong}"))
}

/// The versions of a package that are tagged, highest last.
fn tagged(root: &Path, package: &Package) -> Result<Vec<String>, String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["tag", "--list", &format!("{}*", package.tag_prefix)])
        .output()
        .map_err(|e| format!("git tag: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git tag: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut found: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.strip_prefix(package.tag_prefix))
        .filter(|version| is_version(version))
        .map(String::from)
        .collect();
    found.sort_by_key(|version| numbers(version));
    Ok(found)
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
    let usage = "usage: cargo xtask release versions | notes <package> [--or-unreleased] | head <package> \
         --repo <owner/name> [--releasing <package,...>] | sbom <package> <version> --repo \
         <owner/name> <file>... | branch <name>";
    match args.first().map(String::as_str) {
        Some("versions") => {
            let found = problems(root);
            if !found.is_empty() {
                return Err(found.join("\n"));
            }
            print!("{}", versions(root)?);
            Ok(())
        }
        Some("notes") => {
            let name = args.get(1).ok_or(usage)?;
            let package = PACKAGES
                .iter()
                .find(|package| package.name == name)
                .ok_or_else(|| format!("no package `{name}`; {usage}"))?;
            let or_unreleased = args.get(2).map(String::as_str) == Some("--or-unreleased");
            print!("{}", notes(root, package, or_unreleased)?);
            Ok(())
        }
        Some("head") => {
            let name = args.get(1).ok_or(usage)?;
            let package = PACKAGES
                .iter()
                .find(|package| package.name == name)
                .ok_or_else(|| format!("no package `{name}`; {usage}"))?;
            let mut repo = None;
            let mut releasing: Vec<String> = Vec::new();
            let mut rest = args[2..].iter();
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--repo" => repo = rest.next().cloned(),
                    "--releasing" => {
                        releasing = rest
                            .next()
                            .map(|list| {
                                list.split(',')
                                    .filter(|s| !s.is_empty())
                                    .map(String::from)
                                    .collect()
                            })
                            .unwrap_or_default();
                    }
                    other => return Err(format!("unknown argument `{other}`; {usage}")),
                }
            }
            let repo = repo.ok_or_else(|| format!("--repo owner/name is needed; {usage}"))?;
            let number = |file: &str| {
                read(root, file)?
                    .lines()
                    .find_map(|line| line.strip_prefix("abi ").map(|n| n.trim().to_string()))
                    .ok_or_else(|| format!("{file}: no line `abi N`"))
            };
            let abi = number("crates/kmipkit-ffi/abi.txt")?;
            let agility_abi = number("crates/kmipkit-agility-ffi/abi.txt")?;
            let mut known = Vec::new();
            for other in &PACKAGES {
                known.push((other.name, other.version(root)?, tagged(root, other)?));
            }
            let (packages, c) = linked_releases(package.name, &known, &releasing);
            let usable = |name: &str, version: Option<String>, file: &str| {
                let package = PACKAGES.iter().find(|p| p.name == name)?;
                version.filter(|version| {
                    releasing.iter().any(|r| r == name)
                        || same_interface(root, &package.tag(version), file)
                })
            };
            let c = usable("c", c, "crates/kmipkit-ffi/abi.txt");
            let c_agility = packages.iter().find(|(name, _)| *name == "c-agility");
            let c_agility = usable(
                "c-agility",
                c_agility.and_then(|(_, version)| version.clone()),
                "crates/kmipkit-agility-ffi/abi.txt",
            );
            let version = package.version(root)?;
            print!(
                "{}",
                head(
                    package.name,
                    &version,
                    &packages,
                    c.as_deref(),
                    c_agility.as_deref(),
                    [&abi, &agility_abi],
                    &repo
                )
            );
            Ok(())
        }
        Some("sbom") => {
            let [_, name, version, flag, repo, files @ ..] = args else {
                return Err(usage.to_string());
            };
            let package = PACKAGES.iter().find(|package| package.name == name);
            let package = package.ok_or_else(|| format!("no package `{name}`; {usage}"))?;
            if flag != "--repo" || !is_version(version) {
                return Err(usage.to_string());
            }
            let name_of = |file: &str| file.rsplit('/').next().unwrap_or(file).to_string();
            let names: Vec<String> = files.iter().map(|file| name_of(file)).collect();
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let (section, found) = sbom_section(package, version, &names, repo)?;
            for (name, covers) in &found {
                let file = files.iter().find(|file| name_of(file) == *name);
                let file = file.expect("a name of the files");
                let text = fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
                holds(name, &text, covers)?;
            }
            print!("{section}");
            Ok(())
        }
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
            notes(&root(), package, true).unwrap();
        }
        assert_eq!(PACKAGES[4].tag("1.2.3"), "cpp-v1.2.3");
        assert_eq!(PACKAGES[6].tag("1.2.3"), "bindings/go/v1.2.3");
    }

    #[test]
    fn the_head_of_notes_says_how_to_install_and_lists_every_package() {
        let packages = [
            ("rust", Some("0.2.0".to_string())),
            ("c", Some("0.1.1".to_string())),
            ("java", Some("0.1.0".to_string())),
            ("python", None),
            ("java-agility", Some("0.3.0".to_string())),
            ("cli", Some("0.4.0".to_string())),
        ];
        let go = head(
            "go",
            "0.1.2",
            &packages,
            Some("0.1.1"),
            None,
            ["1", "7"],
            "o/r",
        );
        assert!(go.starts_with("## Install\n"));
        assert!(go.contains("go get github.com/o/r/bindings/go@v0.1.2"));
        assert!(go.contains("[c-v0.1.1](https://github.com/o/r/releases/tag/c-v0.1.1)"));
        assert!(go.contains(
            "[Windows x86_64](https://github.com/o/r/releases/download/c-v0.1.1/\
             kmipkit_c-0.1.1-windows-x86_64.zip)"
        ));
        assert!(go.contains("https://github.com/o/r/blob/bindings/go/v0.1.2/docs/go/install.md"));
        assert!(go.contains(
            "## Libraries\n\n### Rust\n\n| Package | Release | Registry |\n|---|---|---|\n\
             | Library | [rust-v0.2.0](https://github.com/o/r/releases/tag/rust-v0.2.0) | \
             [crates.io](https://crates.io/crates/kmipkit/0.2.0) |"
        ));
        assert!(go.contains(
            "| Library | [c-v0.1.1](https://github.com/o/r/releases/tag/c-v0.1.1) | none"
        ));
        assert!(go.contains("### Python\n\n| Package | Release | Registry |\n|---|---|---|\n| Library | not released yet | |\n"));
        // A language's packages are together, and what is no library is apart.
        let java = &go[go.find("\n### Java\n").unwrap()..go.find("\n### C#\n").unwrap()];
        assert!(java.contains("| Library | [java-v0.1.0]"));
        assert!(java.contains("| Crypto-agility | [java-agility-v0.3.0]"));
        let cli = &go[go.find("\n## CLI\n").unwrap()..go.find("\n## IDE plugins\n").unwrap()];
        assert!(cli.contains("| Command line | [cli-v0.4.0]"));
        assert!(go.ends_with("\n## What changed\n\n"));
        let java = head("java", "0.1.0", &packages, None, None, ["1", "7"], "o/r");
        assert!(java.contains("<version>0.1.0</version>"));
        assert!(java.contains("The jar carries the C library"));
        assert!(!java.contains("kmipkit_c"));
        let go = head("go", "0.1.0", &packages, None, None, ["1", "7"], "o/r");
        assert!(go.contains("a build of it from the source"));
        let csharp = head("csharp", "0.1.0", &packages, None, None, ["1", "7"], "o/r");
        assert!(csharp.contains("dotnet add package KmipKit --version 0.1.0"));
        let python = head("python", "0.1.0", &packages, None, None, ["1", "7"], "o/r");
        assert!(python.contains("pip install kmipkit==0.1.0"));
        let c = head(
            "c",
            "0.1.1",
            &packages,
            Some("0.1.1"),
            None,
            ["1", "7"],
            "o/r",
        );
        assert!(c.contains("kmipkit_c-0.1.1-windows-x86_64.zip"));
        assert!(c.contains("ABI 1"));
        let rust = head("rust", "0.2.0", &packages, None, None, ["1", "7"], "o/r");
        assert!(rust.contains("cargo add kmipkit@0.2.0"));
        let cpp = head(
            "cpp",
            "0.1.0",
            &packages,
            Some("0.1.1"),
            None,
            ["1", "7"],
            "o/r",
        );
        assert!(cpp.contains("kmipkit-cpp-0.1.0.tar.gz"));
        assert!(cpp.contains("ABI 1"));
        let go = |c_agility| {
            head(
                "go-agility",
                "1.0.0",
                &packages,
                Some("0.1.1"),
                c_agility,
                ["1", "7"],
                "o/r",
            )
        };
        let released = go(Some("1.0.1"));
        assert!(released.contains("`kmipkit_c` of ABI 1, "));
        assert!(released.contains("`kmipkit_agility_c` of ABI 7, "));
        assert!(released.contains("/bindings/go-agility@v1.0.0"));
        assert!(released.contains("/download/c-v0.1.1/kmipkit_c-0.1.1-linux-x86_64.tar.gz"));
        assert!(
            released
                .contains("/download/c-agility-v1.0.1/kmipkit_agility_c-1.0.1-linux-x86_64.tar.gz")
        );
        assert!(go(None).contains("a build of it from the source (docs/c/agility.md)"));
        // Each package says how to install itself, and not how Go is; and is
        // in the list once.
        for package in &PACKAGES {
            let listed = LIBRARIES
                .iter()
                .chain(&OTHERS)
                .flat_map(|(_, names)| *names);
            let times = listed.filter(|name| **name == package.name).count();
            assert_eq!(times, 1, "{}", package.name);
            let own = head(
                package.name,
                "1.0.0",
                &packages,
                None,
                None,
                ["1", "7"],
                "o/r",
            );
            let go = own.contains("/bindings/go@v1.0.0\n```");
            assert_eq!(go, package.name == "go", "{}", package.name);
        }
    }

    /// The C library linked from a release of Java or Go alone is its last
    /// release when its version is bumped but not released yet: the same as
    /// the list of packages says.
    #[test]
    fn a_release_alone_links_the_last_release_of_the_c_library() {
        let known = |c: &str| {
            vec![
                (
                    "rust",
                    "0.2.0".to_string(),
                    vec!["0.1.0".into(), "0.2.0".into()],
                ),
                ("c", c.to_string(), vec!["0.1.0".into(), "0.2.0".into()]),
                (
                    "java",
                    "0.2.1".to_string(),
                    vec!["0.1.0".into(), "0.2.0".into()],
                ),
                ("python", "0.1.0".to_string(), vec![]),
            ]
        };
        let java = vec!["java".to_string()];
        let (packages, c) = linked_releases("java", &known("0.2.1"), &java);
        assert_eq!(c.as_deref(), Some("0.2.0"));
        assert!(packages.contains(&("c", Some("0.2.0".into()))));
        assert!(packages.contains(&("python", None)));
        // The package itself is in the list too, at the version of the notes.
        assert!(packages.contains(&("java", Some("0.2.1".into()))));
        // Released together, or already released: that version.
        let both = vec!["java".to_string(), "c".to_string()];
        assert_eq!(
            linked_releases("java", &known("0.2.1"), &both).1.as_deref(),
            Some("0.2.1")
        );
        assert_eq!(
            linked_releases("java", &known("0.2.0"), &java).1.as_deref(),
            Some("0.2.0")
        );
        // Never released: none.
        let mut none = known("0.1.0");
        none[1].2.clear();
        assert_eq!(linked_releases("java", &none, &java).1, None);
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
            assert!(["ready", "unreleased"].contains(&words[3]), "{line}");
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
        let script = script("plan", "Decide");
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
        assert_eq!(loops, 3);
        for package in &PACKAGES {
            let tag = format!("[{}]={}", package.name, package.tag_prefix);
            assert!(workflow.contains(&tag), "{tag}");
        }
    }

    /// An SBOM that holds what the notes say of it.
    fn an_sbom(covers: &str) -> &'static str {
        if covers.contains(NOTHING) {
            r#"{ "bomFormat" : "CycloneDX", "components": [ ] }"#
        } else if covers.contains(BUILT_IN) {
            r#"{ "bomFormat": "CycloneDX", "components": [{ "name" : "openssl-src" }] }"#
        } else {
            r#"{ "bomFormat": "CycloneDX", "components": [{ "name": "kmipkit" }] }"#
        }
    }

    /// The notes of every package name its SBOMs, and there are none without
    /// them, with one too many, or with one that is not what they say.
    #[test]
    fn the_notes_of_every_package_say_its_sboms() {
        for package in &PACKAGES {
            let all = sboms(package.name);
            let names: Vec<String> = all
                .iter()
                .map(|(base, suffix, _)| format!("{base}-1.2.3{suffix}.cdx.json"))
                .collect();
            let mut files: Vec<&str> = names.iter().map(String::as_str).collect();
            files.push("SHA256SUMS");
            let (section, found) = sbom_section(package, "1.2.3", &files, "o/r").unwrap();
            assert!(section.starts_with("## SBOM\n\n"), "{section}");
            let tag = package.tag("1.2.3");
            let link = format!("https://github.com/o/r/blob/{tag}/docs/releases.md#checking-a-");
            assert!(section.contains(&link), "{section}");
            assert_eq!(found.len(), all.len(), "{}", package.name);
            for (name, covers) in &found {
                assert!(section.contains(&format!("| `{name}` | {covers}. |\n")));
                holds(name, an_sbom(covers), covers).unwrap();
                assert!(holds(name, "{}", covers).is_err());
            }
            // Without one of them, or with one nobody knows.
            for (at, name) in names.iter().enumerate() {
                let mut fewer = files.clone();
                fewer.remove(at);
                let without = sbom_section(package, "1.2.3", &fewer, "o/r");
                assert_eq!(without.is_ok(), name.starts_with(GO_OTEL), "{name}");
            }
            let more = [&files[..], &["other-1.2.3.cdx.json"]].concat();
            assert!(sbom_section(package, "1.2.3", &more, "o/r").is_err());
            assert!(sbom_section(package, "1.2.3", &["SHA256SUMS"], "o/r").is_err());
        }
        // The C library inside has its own version; the package has not.
        let [c, java] = ["c", "java"].map(|name| PACKAGES.iter().find(|p| p.name == name).unwrap());
        let library = [
            "kmipkit_c-1.0.0-system-openssl.cdx.json",
            "kmipkit_c-1.0.0-vendored-openssl.cdx.json",
        ];
        assert!(sbom_section(c, "1.2.3", &library, "o/r").is_err());
        for (own, right) in [
            ("kmipkit-1.2.3.cdx.json", true),
            ("kmipkit-1.0.0.cdx.json", false),
        ] {
            let files = [&library[..], &[own]].concat();
            assert_eq!(sbom_section(java, "1.2.3", &files, "o/r").is_ok(), right);
        }
        // The words of the notes against what the SBOM has.
        let [system, built_in, nothing] = [SYSTEM, BUILT_IN, NOTHING];
        assert!(holds("x", an_sbom(built_in), system).is_err());
        assert!(holds("x", an_sbom(system), built_in).is_err());
        assert!(holds("x", an_sbom(system), nothing).is_err());
        assert!(holds("x", an_sbom(nothing), "The package").is_err());
    }

    /// The scripts of the release workflow that write the SBOMs of the
    /// packages, gather the files and put the section in the notes, run for
    /// every package: what a release would have.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_workflow_puts_the_sboms_of_every_package_in_its_notes() {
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
        for (name, text) in [("cargo", "#!/bin/sh\necho '## SBOM'; echo\n"), ("jq", jq)] {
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
        fs::create_dir_all(artifacts.join("notes")).unwrap();
        fs::rename(dir.join("out"), artifacts.join("release-package-sbom")).unwrap();
        for package in &PACKAGES {
            let notes = "## What changed\n\n---\n\n- a\n\n---\n\nBuilt from 0.\n";
            fs::write(artifacts.join(format!("notes/{}.md", package.name)), notes).unwrap();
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
            let (_, found) = sbom_section(package, version(package.name), &names, "o/r").unwrap();
            assert_eq!(found.len(), sboms(package.name).len(), "{}", package.name);
            let sums = fs::read_to_string(files.join("SHA256SUMS")).unwrap();
            for (name, covers) in &found {
                holds(name, &fs::read_to_string(files.join(name)).unwrap(), covers).unwrap();
                assert!(sums.contains(name), "{name}");
            }
            let notes = dir.join(format!("notes/{}.md", package.name));
            assert_eq!(
                fs::read_to_string(notes).unwrap(),
                "## What changed\n\n---\n\n- a\n\n## SBOM\n\n---\n\nBuilt from 0.\n"
            );
        }
        // An SBOM that `release sbom` does not find stops the run.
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
        let file = "verifications/java/pom.xml";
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
