//! The releases of GitHub (decision 0078): one for each version of the
//! libraries, `KMIPKit X.Y.Z` with the tag `vX.Y.Z`, that has the files of
//! every package. Which one a run makes or updates, with which steps, and
//! its text. The workflow (`.github/workflows/release.yml`) carries the
//! steps out.
//!
//! - `release files <package> <version> <directory>`: checks the SBOMs of a
//!   package, gives its files the names they have in a release, where those
//!   of every package are together, and writes their checksums.
//! - `release plan --repo <owner/name> --sha <commit> --packages <["p",...]>
//!   --versions <{"p":"X.Y.Z",...}> --files <directory> --out <directory>
//!   [--dry-run | --tagged]`: what is on GitHub (read with `gh`) against
//!   what the run has. Writes `steps.tsv`, `body.md`, `summary.md`, and
//!   `outputs` for the jobs of the registries. With `--tagged` nothing is
//!   released: only where each package is.
//!
//! The text is always written whole, from what GitHub has: a run that was
//! cut, or two at once, lose nothing of it. What says that a package is
//! whole in a release is its file of checksums, uploaded after the others.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::release::{
    LIBRARIES, OTHERS, PACKAGES, Package, check_sboms, from_line, holds, install, is_version,
    last_alone, numbers, section, sums_file,
};

/// GitHub refuses a text of more than 125 000 characters.
const LIMIT: usize = 124_000;

/// A file of a release of GitHub.
#[derive(Clone, Debug, PartialEq)]
struct Asset {
    /// `<package> <version>: <name>`, which this module gives it.
    label: String,
    name: String,
    created: String,
    /// `sha256:...`, or `broken` for an upload that did not end.
    digest: String,
}

/// A release of GitHub.
#[derive(Clone, Debug, Default, PartialEq)]
struct Release {
    tag: String,
    draft: bool,
    published: String,
    assets: Vec<Asset>,
}

/// What a run releases, and what there is.
struct Input<'a> {
    repo: &'a str,
    sha: &'a str,
    /// `YYYY-MM-DDTHH:MM:SSZ`.
    now: &'a str,
    /// The packages of the run, in order.
    packages: Vec<&'static Package>,
    /// The version of every package in the commit of the run, and `go/otel`.
    versions: BTreeMap<String, String>,
    /// The files of each package of the run: name and digest.
    files: BTreeMap<String, Vec<(String, String)>>,
    releases: Vec<Release>,
    /// Every tag, and its commit.
    tags: BTreeMap<String, String>,
    /// A file of the repository at a revision.
    show: &'a dyn Fn(&str, &str) -> Option<String>,
    dry_run: bool,
}

/// One thing for the workflow to do, in order.
#[derive(Clone, Debug, PartialEq)]
enum Step {
    /// A draft, which only who can write sees.
    Create(String, String),
    /// Files that are not there: path and label. With `true`, what an
    /// earlier run left in a draft, or half uploaded, is replaced.
    Upload(String, bool, Vec<(String, String)>),
    /// A tag of a package.
    Tag(String),
    /// The draft is made public; with `true`, as the latest.
    Publish(String, bool),
    /// The text of a release that is public.
    Edit(String),
}

#[derive(Debug, Default)]
struct Plan {
    /// The tag of the release, or empty if there is nothing to release.
    target: String,
    steps: Vec<Step>,
    body: String,
    /// The packages the registries may publish.
    released: Vec<&'static str>,
    /// Of those, the release that has the files.
    place: BTreeMap<&'static str, String>,
    warnings: Vec<String>,
}

/// Where a version of a package is: the tag of its release.
type Places = BTreeMap<(&'static str, (u64, u64, u64)), String>;

/// Whether a package is one of the libraries, whose versions number the
/// releases; the others are the tools and integrations.
fn is_library(package: &str) -> bool {
    let language = package.strip_suffix("-agility").unwrap_or(package);
    LIBRARIES.iter().any(|(_, names)| names[0] == language)
}

fn number(version: &str) -> (u64, u64, u64) {
    numbers(version).unwrap_or_default()
}

fn dotted((x, y, z): (u64, u64, u64)) -> String {
    format!("{x}.{y}.{z}")
}

/// The number of a release of KMIPKit, from its tag `vX.Y.Z`.
fn of_kmipkit(tag: &str) -> Option<(u64, u64, u64)> {
    tag.strip_prefix('v')
        .filter(|version| is_version(version))
        .and_then(numbers)
}

impl Asset {
    /// The package it is of, and its version.
    fn of(&self) -> Option<(&'static Package, &str)> {
        let (name, version) = self.label.split_once(": ")?.0.split_once(' ')?;
        let package = PACKAGES.iter().find(|package| package.name == name)?;
        Some((package, version))
    }
}

/// The packages whole in a release: the version, when it was uploaded, and
/// the names of its files, the checksums last.
fn whole(release: &Release) -> Vec<(&'static Package, String, String, Vec<String>)> {
    let mut found = Vec::new();
    for asset in &release.assets {
        let Some((package, version)) = asset.of() else {
            continue;
        };
        if asset.name != sums_file(package.name, version) || asset.digest == "broken" {
            continue;
        }
        let its = release.assets.iter().filter(|other| {
            let same = |of: (&Package, &str)| of.0.name == package.name && of.1 == version;
            other.name != asset.name && other.of().is_some_and(same)
        });
        let mut names: Vec<String> = its.map(|other| other.name.clone()).collect();
        names.sort();
        names.push(asset.name.clone());
        found.push((package, version.to_string(), asset.created.clone(), names));
    }
    found
}

/// Where every version of every package that can be downloaded is.
fn places(input: &Input<'_>) -> Places {
    let mut found = Places::new();
    for release in input.releases.iter().filter(|release| !release.draft) {
        if of_kmipkit(&release.tag).is_some() {
            for (package, version, ..) in whole(release) {
                found.insert((package.name, number(&version)), release.tag.clone());
            }
            continue;
        }
        // Up to 1.3.0, a release for each package.
        for package in &PACKAGES {
            let version = release.tag.strip_prefix(package.tag_prefix);
            if let Some(version) = version.filter(|version| is_version(version)) {
                let key = (package.name, number(version));
                found.entry(key).or_insert_with(|| release.tag.clone());
            }
        }
    }
    found
}

/// The highest version of a package that is tagged.
fn highest(input: &Input<'_>, package: &Package) -> Option<(u64, u64, u64)> {
    let of = |tag: &String| numbers(tag.strip_prefix(package.tag_prefix)?);
    input.tags.keys().filter_map(of).max()
}

/// The release a run makes or updates, and whether it is the latest.
///
/// - One that has a package of the run already: an earlier run was cut.
/// - A library above the number of the latest release makes one with the
///   highest version of the libraries of the run. So does a fix of an older
///   line, whose version is below another of its package.
/// - Anything else updates the latest one.
fn target(
    input: &Input<'_>,
    packages: &[&'static Package],
    places: &Places,
) -> Result<(String, bool), String> {
    let version = |package: &Package| number(&input.versions[package.name]);
    let public = input.releases.iter().filter(|release| !release.draft);
    let latest = public.filter_map(|release| of_kmipkit(&release.tag)).max();
    let has = |package: &&'static Package| {
        let place = places.get(&(package.name, version(package)))?;
        of_kmipkit(place)
    };
    let libraries: Vec<_> = packages.iter().filter(|p| is_library(p.name)).collect();
    let above = libraries.iter().map(|package| version(package)).max();
    let older = libraries
        .iter()
        .any(|package| Some(version(package)) < highest(input, package));
    let found = if let Some(place) = packages.iter().find_map(has) {
        Some(place)
    } else if above.is_some() && (older || above > latest) {
        above
    } else {
        latest
    };
    let found = found.ok_or(
        "there is no release KMIPKit X.Y.Z yet to have these files: a library makes it, and none \
         is released in this run",
    )?;
    Ok((format!("v{}", dotted(found)), Some(found) >= latest))
}

fn plan(input: &Input<'_>) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let version = |package: &Package| input.versions[package.name].as_str();
    let mut packages = input.packages.clone();
    packages.retain(|package| {
        let tag = package.tag(version(package));
        match input.tags.get(&tag) {
            Some(commit) if commit != input.sha => {
                plan.warnings.push(format!(
                    "{tag} is the tag of the commit {commit}, not of {}: nothing done with {}",
                    input.sha, package.name
                ));
                false
            }
            _ => true,
        }
    });
    if packages.is_empty() {
        return Ok(plan);
    }
    let mut places = places(input);
    let (tag, latest) = target(input, &packages, &places)?;
    let before = input.releases.iter().find(|release| release.tag == tag);
    let public = before.is_some_and(|release| !release.draft);
    let there = before.map(whole).unwrap_or_default();
    // A run that was cut left a draft: with its tags begun, its files are the
    // ones of those tags, and only that run can finish it.
    for draft in input.releases.iter().filter(|release| release.draft) {
        let begun = |(package, version): (&Package, &str)| {
            let commit = input.tags.get(&package.tag(version));
            commit.is_some_and(|commit| commit != input.sha)
        };
        if draft.assets.iter().filter_map(Asset::of).any(begun) {
            return Err(format!(
                "{} is a draft whose tags are begun: start the failed jobs of its run again first",
                draft.tag
            ));
        }
        if of_kmipkit(&draft.tag).is_some() && draft.tag != tag {
            plan.warnings
                .push(format!("{} is still a draft: its run was cut", draft.tag));
        }
        // What another run left would be made public with this one's.
        let known = |(package, version): (&Package, &str)| {
            let its = |other: &&Package| other.name == package.name;
            input.tags.contains_key(&package.tag(version))
                || (packages.iter().any(its) && input.versions[package.name] == version)
        };
        let other = |asset: &&Asset| !asset.of().is_some_and(known);
        if draft.tag == tag
            && let Some(other) = draft.assets.iter().find(other)
        {
            return Err(format!(
                "the draft {tag} has {}, which this run does not release: start the failed jobs \
                 of its run again, or delete the draft",
                other.name
            ));
        }
    }

    // The files.
    let (mut fresh, mut replaced) = (Vec::new(), Vec::new());
    let (mut fresh_sums, mut replaced_sums) = (Vec::new(), Vec::new());
    let (mut tags, mut added) = (Vec::new(), Vec::new());
    for package in &packages {
        let its = version(package);
        let label = format!("{} {its}: ", package.name);
        let sums = sums_file(package.name, its);
        // Its files are in a public release: released before.
        let place = places.get(&(package.name, number(its))).cloned();
        if place.is_none() {
            let files = input.files.get(package.name).map_or(&[][..], Vec::as_slice);
            if !files.iter().any(|(name, _)| *name == sums) {
                return Err(format!("{} {its}: no {sums} among its files", package.name));
            }
            for (name, digest) in files {
                let old = before.and_then(|b| b.assets.iter().find(|asset| asset.name == *name));
                let path = (format!("{}/{name}", package.name), format!("{label}{name}"));
                let (new, again) = if *name == sums {
                    (&mut fresh_sums, &mut replaced_sums)
                } else {
                    (&mut fresh, &mut replaced)
                };
                match old {
                    None => new.push(path),
                    Some(old) if old.digest == *digest => {}
                    Some(old) if !public || old.digest == "broken" => again.push(path),
                    Some(_) => {
                        return Err(format!(
                            "{tag} has another {name}, of a run that was cut, and no file of a \
                             public release is replaced: start the failed jobs of that run again, \
                             which still has its files"
                        ));
                    }
                }
            }
            let names = files.iter().map(|(name, _)| name.clone());
            let mut names: Vec<String> = names.filter(|name| *name != sums).collect();
            names.sort();
            names.push(sums);
            added.push((*package, its.to_string(), input.now.to_string(), names));
        }
        let mut wanted = vec![package.tag(its)];
        // Released with `go`, at its version and commit.
        if package.name == "go"
            && let Some(otel) = input.versions.get("go/otel")
        {
            wanted.push(format!("bindings/go/otel/v{otel}"));
        }
        wanted.retain(|tag| !input.tags.contains_key(tag));
        tags.extend(wanted.into_iter().map(Step::Tag));
        plan.released.push(package.name);
        let place = place.unwrap_or_else(|| tag.clone());
        plan.place.insert(package.name, place.clone());
        places.insert((package.name, number(its)), place);
    }
    // A release is a draft until it has every file and every tag. In one
    // that is public the tag goes first: it says which commit the files are
    // of, and no run of another commit adds to them.
    if before.is_none() {
        plan.steps
            .push(Step::Create(tag.clone(), format!("KMIPKit {}", &tag[1..])));
    }
    if public {
        plan.steps.append(&mut tags);
    }
    for (files, again) in [
        (fresh, false),
        (replaced, true),
        (fresh_sums, false),
        (replaced_sums, true),
    ] {
        if !files.is_empty() {
            plan.steps.push(Step::Upload(tag.clone(), again, files));
        }
    }
    plan.steps.append(&mut tags);
    plan.steps.push(if public {
        Step::Edit(tag.clone())
    } else {
        Step::Publish(tag.clone(), latest)
    });

    // The two C libraries that the command of Go and the options of CMake
    // download: they must look for them where they are.
    for (library, file, prefix) in &C_TAGS {
        let stated = (input.show)(input.sha, file).and_then(|text| from_line(&text, prefix));
        let place = input.versions.get(*library);
        let place = place.and_then(|its| places.get(&(*library, number(its))));
        if let (Some(stated), Some(place)) = (stated, place)
            && stated != *place
        {
            return Err(format!(
                "{file}: `{prefix}` says {stated}, and the release that has {library} is {place}"
            ));
        }
    }

    // What the release has after the steps: what was there, and this run's.
    let since = before.map_or("", |release| release.published.as_str());
    let mut has: Vec<Part> = Vec::new();
    for (package, version, date, files) in there.into_iter().chain(added) {
        has.retain(|part| part.package.name != package.name || part.version != version);
        let update = public && date.as_str() > since;
        has.push(Part {
            package,
            version,
            date,
            files,
            update,
        });
    }
    plan.body = body(input, &tag, latest, &has, &places);
    plan.target = tag;
    Ok(plan)
}

/// A package at a version, in the release that is written.
struct Part {
    package: &'static Package,
    version: String,
    date: String,
    files: Vec<String>,
    /// Added after the release was made.
    update: bool,
}

/// Where the command `kmipkit-library` of Go and the options of CMake say
/// that the C libraries are: the library, the file, and what is before the
/// tag of the release.
pub(crate) const C_TAGS: [(&str, &str, &str); 4] = [
    (
        "c",
        "bindings/go/cmd/kmipkit-library/main.go",
        "cTag       = ",
    ),
    (
        "c-agility",
        "bindings/go/cmd/kmipkit-library/main.go",
        "agilityTag = ",
    ),
    (
        "c",
        "bindings/cpp/CMakeLists.txt",
        "set(KMIPKIT_C_RELEASE_TAG ",
    ),
    (
        "c-agility",
        "bindings/cpp-agility/CMakeLists.txt",
        "set(KMIPKIT_AGILITY_C_RELEASE_TAG ",
    ),
];

/// `Java`, `Java, crypto-agility`, `Command line`.
fn title(package: &str) -> String {
    let name = install(package, "", "").name;
    let language = LIBRARIES.iter().find(|(_, names)| names.contains(&package));
    match language {
        Some((language, _)) if name == "Library" => (*language).to_string(),
        Some((language, _)) if name == "Crypto-agility" => format!("{language}, crypto-agility"),
        Some((language, _)) => format!("{language}, {name}"),
        None => name.to_string(),
    }
}

/// The text of the release `tag`.
fn body(input: &Input<'_>, tag: &str, latest: bool, has: &[Part], places: &Places) -> String {
    let github = format!("https://github.com/{}", input.repo);
    // A package is read at its tag, or at the commit that is going to have it.
    let revision = |package: &Package, version: &str| {
        let its = package.tag(version);
        if input.tags.contains_key(&its) {
            its
        } else {
            input.sha.to_string()
        }
    };
    // The version of each package that the table has: the highest, or in a
    // release of an older line, the one of its commit.
    let row = |package: &Package| {
        let limit = input.versions.get(package.name).map(|its| number(its));
        let here = |version: &(u64, u64, u64)| {
            has.iter()
                .any(|part| part.package.name == package.name && number(&part.version) == *version)
        };
        places
            .keys()
            .filter(|(name, version)| {
                *name == package.name && (latest || here(version) || Some(*version) <= limit)
            })
            .map(|(_, version)| dotted(*version))
            .next_back()
    };
    let mut head = String::from("## Install\n\n| | |\n|---|---|\n");
    for (language, names) in &LIBRARIES {
        let package = by_name(names[0]);
        let Some(version) = row(package) else {
            continue;
        };
        let command = match package.name {
            "rust" => format!("`cargo add kmipkit@{version}`"),
            "java" => format!("`io.github.kmipkit:kmipkit:{version}`"),
            "csharp" => format!("`dotnet add package KmipKit --version {version}`"),
            "python" => format!("`pip install kmipkit=={version}`"),
            "go" => format!(
                "`go get github.com/{}/bindings/go@v{version}`, and the C library",
                input.repo
            ),
            "node" => format!("`npm install kmipkit@{version}`"),
            "cpp" => "the sources, in the table below, and the C library".to_string(),
            _ => "the archive of your platform, in the table below".to_string(),
        };
        let guide = install(package.name, &version, input.repo).guide;
        let at = package.tag(&version);
        writeln!(
            head,
            "| {language} | {command} ([more]({github}/blob/{at}/{guide})) |"
        )
        .expect("a String");
    }
    head.push_str(
        "\n## Libraries\n\nEach package has its own version. The name of a package leads to how to \
         install it, and its version to its changes.\n",
    );
    // A table for each language, under *Libraries*, and one for each of the others.
    let libraries = LIBRARIES.iter().map(|group| ("###", group));
    for (level, (group, names)) in libraries.chain(OTHERS.iter().map(|group| ("##", group))) {
        let mut rows = String::new();
        for name in *names {
            let package = by_name(name);
            let Some(version) = row(package) else {
                // An older line may not have had it.
                if latest {
                    let its = install(name, "", input.repo).name;
                    writeln!(rows, "| {its} | not released yet | | |").expect("a String");
                }
                continue;
            };
            let its = install(name, &version, input.repo);
            let at = package.tag(&version);
            let registry = its
                .registry
                .map_or_else(String::new, |(name, url)| format!("[{name}]({url})"));
            let part = has
                .iter()
                .find(|part| part.package.name == *name && part.version == version);
            let files = match (part, places.get(&(package.name, number(&version)))) {
                (Some(part), _) => links(&github, tag, part),
                (None, Some(place)) => {
                    let called = of_kmipkit(place)
                        .map_or_else(|| place.clone(), |n| format!("KMIPKit {}", dotted(n)));
                    format!("in [{called}]({github}/releases/tag/{place})")
                }
                (None, None) => String::new(),
            };
            writeln!(
                rows,
                "| [{}]({github}/blob/{at}/{}) | [{version}]({github}/blob/{at}/{}) | {registry} | {files} |",
                its.name, its.guide, package.changelog
            )
            .expect("a String");
        }
        if !rows.is_empty() {
            write!(
                head,
                "\n{level} {group}\n\n| Package | Version | Registry | Files |\n|---|---|---|---|\n{rows}"
            )
            .expect("a String");
        }
    }

    let abi = |library: &str, file: &str| {
        let version = row(by_name(library))?;
        let text = (input.show)(&revision(by_name(library), &version), file)?;
        let abi = from_line(&text, "abi ")?;
        Some(format!("`{}` {version}: ABI {abi}. ", its_library(library)))
    };
    let abis = [
        abi("c", "crates/kmipkit-ffi/abi.txt"),
        abi("c-agility", "crates/kmipkit-agility-ffi/abi.txt"),
    ];
    let abis: String = abis.into_iter().flatten().collect();
    let tail = format!(
        "\n## The files\n\n\
         KMIP 2.0, 2.1 and 3.0 (3.0 as in the OASIS draft). {abis}Each package is built from the \
         commit of its tag, by the release workflow, and each file has a build provenance \
         attestation. `SHA256SUMS-<package>-<version>` has the checksums of a package's files \
         ([checking a download]({github}/blob/{0}/docs/releases.md#checking-a-download)); \
         `sbom-<package>-<version>-...cdx.json` are its software bills of materials \
         ([what each covers]({github}/blob/{0}/docs/releases.md#what-an-sbom-covers)).\n",
        input.sha
    );

    // The changes of each, whole; the longest gives way to a link until all fit.
    let changes = |part: &Part| {
        let version = &part.version;
        let revision = revision(part.package, version);
        let file = part.package.changelog;
        let mut text = (input.show)(&revision, file)?;
        if input.dry_run {
            text = crate::changelog::gathered_at(&text, file, |its| (input.show)(&revision, its))?;
        }
        // One `#` more: they are under the title of the package.
        let its = section(&text, version, input.dry_run)?;
        let at = format!("{github}/blob/{}", part.package.tag(version));
        let its = absolute(&its, &at, file);
        let its = its.lines().map(|line| match line.strip_prefix("###") {
            Some(rest) => format!("####{rest}\n"),
            None => format!("{line}\n"),
        });
        Some(its.collect::<String>())
    };
    let order = |part: &&Part| {
        let names = LIBRARIES
            .iter()
            .chain(&OTHERS)
            .flat_map(|(_, names)| *names);
        names
            .into_iter()
            .position(|name| *name == part.package.name)
    };
    let mut updates: Vec<&Part> = has.iter().filter(|part| part.update).collect();
    updates.sort_by_key(order);
    updates.sort_by(|a, b| b.date.cmp(&a.date));
    let mut first: Vec<&Part> = has.iter().filter(|part| !part.update).collect();
    first.sort_by_key(order);
    let link = |part: &Part| {
        format!(
            "The whole list is in [its changelog]({github}/blob/{}/{}).\n",
            part.package.tag(&part.version),
            part.package.changelog
        )
    };
    let mut entries: Vec<(String, String)> = Vec::new();
    for part in updates.iter().chain(&first) {
        let name = format!("{} {}", title(part.package.name), part.version);
        let title = if part.update {
            format!("\n### {}: {name}\n\n", &part.date[..10])
        } else {
            format!("\n### {name}\n\n")
        };
        entries.push((title, changes(part).unwrap_or_else(|| link(part))));
    }
    // What a program may have to change, if the version has a page for it.
    let page = format!("docs/upgrading-to-{}.md", &tag[1..]);
    let at = if input.tags.contains_key(tag) {
        tag
    } else {
        input.sha
    };
    let upgrade = (input.show)(at, &page).map_or_else(String::new, |_| {
        format!(
            "\nWhat a program may have to change, and what to do: \
             [upgrading to {}]({github}/blob/{tag}/{page}).\n",
            &tag[1..]
        )
    });
    let size = |text: &str| text.chars().count();
    loop {
        let all: usize = entries.iter().map(|(a, b)| size(a) + size(b)).sum();
        if size(&head) + size(&upgrade) + size(&tail) + all + 200 <= LIMIT {
            break;
        }
        let parts = updates.iter().chain(&first);
        let longest = entries
            .iter_mut()
            .zip(parts)
            .max_by_key(|((_, text), _)| size(text));
        match longest {
            Some(((_, text), part)) if size(text) > size(&link(part)) => *text = link(part),
            _ => break,
        }
    }
    let joined = |entries: &[(String, String)]| -> String {
        entries.iter().flat_map(|(a, b)| [a.as_str(), b]).collect()
    };
    let (updates, first) = entries.split_at(updates.len());
    let updates = if updates.is_empty() {
        "\nNone yet: every file is the one this release was made with.\n".to_string()
    } else {
        joined(updates)
    };
    format!(
        "{head}\n## Updates\n{updates}\n## What changed\n{upgrade}{}{tail}",
        joined(first)
    )
}

/// The text of a changelog with its links to other files of the repository
/// whole: from the page of a release they would lead nowhere.
fn absolute(text: &str, at: &str, changelog: &str) -> String {
    let folder = changelog.rsplit_once('/').map_or("", |(folder, _)| folder);
    let mut out = String::new();
    for (count, piece) in text.split("](").enumerate() {
        if count > 0 {
            out.push_str("](");
        }
        let end = piece.find([')', '#']).unwrap_or(piece.len());
        let (target, rest) = piece.split_at(end);
        match crate::site::resolve(folder, target) {
            Some(path) if count > 0 && target.starts_with("../") => {
                write!(out, "{at}/{path}{rest}").expect("a string takes any text");
            }
            _ => out.push_str(piece),
        }
    }
    out
}

fn its_library(package: &str) -> &'static str {
    if package == "c" {
        "kmipkit_c"
    } else {
        "kmipkit_agility_c"
    }
}

fn by_name(name: &str) -> &'static Package {
    let package = PACKAGES.iter().find(|package| package.name == name);
    package.expect("a package of PACKAGES")
}

/// A link to each file, called by what follows the version in its name.
fn links(github: &str, tag: &str, part: &Part) -> String {
    let link = |name: &String| {
        let called = if *name == sums_file(part.package.name, &part.version) {
            "SHA256SUMS"
        } else {
            let rest = name.split_once(&part.version).map_or("", |(_, rest)| rest);
            rest.trim_start_matches(['-', '_', '.'])
        };
        format!("[{called}]({github}/releases/download/{tag}/{name})")
    };
    part.files.iter().map(link).collect::<Vec<_>>().join(", ")
}

/// The name of a file of a package in a release, which has those of all:
/// the SBOMs, the checksums, and what has no version in its name, are
/// called by the package.
fn name_in_release(package: &str, version: &str, file: &str) -> String {
    if file.ends_with(".cdx.json") {
        format!("sbom-{package}-{version}-{file}")
    } else if file.contains(version) {
        file.to_string()
    } else {
        format!("kmipkit-{package}-{version}-{file}")
    }
}

/// `release files`: the files of a package in `directory`, checked, with
/// the names of a release, and their checksums.
fn files(package: &Package, version: &str, directory: &Path) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("{}: {e}", directory.display());
    let names = names(directory)?;
    let listed: Vec<&str> = names.iter().map(String::as_str).collect();
    for (name, covers) in check_sboms(package, version, &listed)? {
        let text = fs::read_to_string(directory.join(&name)).map_err(fail)?;
        holds(&name, &text, &covers)?;
    }
    let mut sums = BTreeMap::new();
    for name in &names {
        let to = name_in_release(package.name, version, name);
        let digest = digest(&directory.join(name))?;
        fs::rename(directory.join(name), directory.join(&to)).map_err(fail)?;
        sums.insert(to, digest);
    }
    let sums: String = sums
        .iter()
        .map(|(name, digest)| format!("{digest}  {name}\n"))
        .collect();
    fs::write(directory.join(sums_file(package.name, version)), sums).map_err(fail)
}

fn names(directory: &Path) -> Result<Vec<String>, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", directory.display());
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).map_err(fail)? {
        found.push(entry.map_err(fail)?.file_name().to_string_lossy().into());
    }
    found.sort();
    Ok(found)
}

fn digest(file: &Path) -> Result<String, String> {
    let bytes = fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The steps as the workflow reads them: a line each, with tabs.
fn lines(steps: &[Step], files: &str) -> String {
    let mut out = String::new();
    for step in steps {
        out.push_str(&match step {
            Step::Create(tag, title) => format!("create\t{tag}\t{title}"),
            Step::Upload(tag, again, each) => {
                let verb = if *again { "replace" } else { "upload" };
                let each = each
                    .iter()
                    .map(|(path, label)| format!("\t{files}/{path}#{label}"));
                format!("{verb}\t{tag}{}", each.collect::<String>())
            }
            Step::Tag(tag) => format!("tag\t{tag}"),
            Step::Publish(tag, latest) => format!("publish\t{tag}\t{latest}"),
            Step::Edit(tag) => format!("edit\t{tag}"),
        });
        out.push('\n');
    }
    out
}

/// What a person reads before the release, or after it.
fn summary(plan: &Plan) -> String {
    let mut out = String::new();
    for warning in &plan.warnings {
        writeln!(out, "- **Note**: {warning}").expect("a String");
    }
    if plan.target.is_empty() {
        return out + "\nNo release is made or updated.\n";
    }
    writeln!(out, "\n## The release {}\n", plan.target).expect("a String");
    for step in &plan.steps {
        let said = match step {
            Step::Create(tag, title) => format!("Make the draft `{tag}`, *{title}*"),
            Step::Upload(tag, again, each) => {
                let names = each
                    .iter()
                    .map(|(path, _)| format!("`{}`", path.rsplit('/').next().unwrap_or(path)));
                format!(
                    "{} {} files in `{tag}`: {}",
                    if *again { "Replace" } else { "Upload" },
                    each.len(),
                    names.collect::<Vec<_>>().join(", ")
                )
            }
            Step::Tag(tag) => format!("Tag `{tag}`"),
            Step::Publish(tag, true) => format!("Make `{tag}` public, as the latest"),
            Step::Publish(tag, false) => format!("Make `{tag}` public, not as the latest"),
            Step::Edit(tag) => format!("Write the text of `{tag}` again"),
        };
        writeln!(out, "1. {said}").expect("a String");
    }
    let size = plan.body.chars().count();
    writeln!(
        out,
        "\n## Its text ({size} characters)\n\n---\n\n{}",
        plan.body
    )
    .expect("a String");
    out
}

/// The outputs of the job: `released` and `where`, in JSON.
fn outputs(plan: &Plan) -> String {
    let released: Vec<String> = plan.released.iter().map(|p| format!("\"{p}\"")).collect();
    let place: Vec<String> = plan
        .place
        .iter()
        .map(|(package, tag)| format!("\"{package}\":\"{tag}\""))
        .collect();
    format!(
        "released=[{}]\nwhere={{{}}}\n",
        released.join(","),
        place.join(",")
    )
}

fn output(program: &str, arguments: &[&str], root: &Path) -> Result<String, String> {
    let output = Command::new(program)
        .args(arguments)
        .current_dir(root)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if !output.status.success() {
        let said = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{program} {}: {}", arguments[0], said.trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The releases of GitHub, with the files of those of KMIPKit.
const RELEASES: &str = r#".[] | .tag_name as $tag
    | (["release", $tag, (.draft | tostring), (.published_at // "")] | @tsv),
      (select($tag | test("^v[0-9]")) | .assets[]
        | ["asset", (.label // ""), .name, .created_at,
           (if .state == "uploaded" then (.digest // "") else "broken" end)] | @tsv)"#;

fn read_releases(text: &str) -> Result<Vec<Release>, String> {
    let mut found: Vec<Release> = Vec::new();
    for line in text.lines() {
        match line.split('\t').collect::<Vec<_>>()[..] {
            ["release", tag, draft, published] => found.push(Release {
                tag: tag.into(),
                draft: draft == "true",
                published: published.into(),
                assets: Vec::new(),
            }),
            ["asset", label, name, created, digest] => {
                let release = found.last_mut().ok_or("a file of no release")?;
                release.assets.push(Asset {
                    label: label.into(),
                    name: name.into(),
                    created: created.into(),
                    digest: digest.into(),
                });
            }
            _ => return Err(format!("the releases of GitHub: `{line}`")),
        }
    }
    Ok(found)
}

/// The strings of a list or an object of JSON of the workflow: names of
/// packages and versions, which have nothing to escape.
fn strings(json: &str) -> Vec<String> {
    let parts = json.split('"').skip(1).step_by(2);
    parts.map(String::from).collect()
}

/// `cargo xtask release files | plan`.
pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let usage = "usage: cargo xtask release files <package> <version> <directory> | plan --repo \
         <owner/name> --sha <commit> --packages <json> --versions <json> --files <directory> \
         --out <directory> [--dry-run | --tagged]";
    if let [verb, name, version, directory] = args
        && verb == "files"
    {
        let package = PACKAGES.iter().find(|package| package.name == name);
        let package = package.ok_or_else(|| format!("no package `{name}`; {usage}"))?;
        if !is_version(version) {
            return Err(usage.to_string());
        }
        return files(package, version, Path::new(directory));
    }
    let mut given = BTreeMap::new();
    let mut flags = BTreeSet::new();
    let mut rest = args[1..].iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--dry-run" | "--tagged" => {
                flags.insert(arg.as_str());
            }
            "--repo" | "--sha" | "--packages" | "--versions" | "--files" | "--out" => {
                given.insert(arg.as_str(), rest.next().ok_or(usage)?.as_str());
            }
            other => return Err(format!("unknown argument `{other}`; {usage}")),
        }
    }
    let get = |name: &str| given.get(name).copied().ok_or(usage);
    let (repo, sha, from) = (get("--repo")?, get("--sha")?, get("--files")?);
    let versions = strings(get("--versions")?);
    let (versions, _) = versions.as_chunks::<2>();
    let versions = versions
        .iter()
        .map(|[name, its]| (name.clone(), its.clone()));
    let versions: BTreeMap<_, _> = versions.collect();
    let chosen = strings(get("--packages")?);
    let packages: Vec<_> = PACKAGES
        .iter()
        .filter(|package| chosen.iter().any(|name| name == package.name))
        .collect();
    if packages.len() != chosen.len() || packages.iter().any(|p| !versions.contains_key(p.name)) {
        return Err(format!("a package with no version, or not known; {usage}"));
    }
    let mut its = BTreeMap::new();
    for package in &packages {
        let directory = Path::new(from).join(package.name);
        if !flags.contains("--tagged") {
            let mut list = Vec::new();
            for name in names(&directory)? {
                let digest = format!("sha256:{}", digest(&directory.join(&name))?);
                list.push((name, digest));
            }
            its.insert(package.name.to_string(), list);
        }
    }
    let api = format!("repos/{repo}/releases?per_page=100");
    let releases = output("gh", &["api", "--paginate", &api, "--jq", RELEASES], root)?;
    let format = "--format=%(refname:strip=2) %(objectname) %(*objectname)";
    let tags = output("git", &["for-each-ref", format, "refs/tags"], root)?;
    let tags = tags.lines().filter_map(|line| {
        let mut words = line.split(' ').filter(|word| !word.is_empty());
        let (tag, its) = (words.next()?, words.next()?);
        Some((tag.to_string(), words.next().unwrap_or(its).to_string()))
    });
    let show = |revision: &str, file: &str| {
        output("git", &["show", &format!("{revision}:{file}")], root).ok()
    };
    let now = output("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"], root)?;
    let input = Input {
        repo,
        sha,
        now: now.trim(),
        packages,
        versions,
        files: its,
        releases: read_releases(&releases)?,
        tags: tags.collect(),
        show: &show,
        dry_run: flags.contains("--dry-run"),
    };
    let plan = if flags.contains("--tagged") {
        tagged(&input)?
    } else {
        plan(&input)?
    };
    let out = Path::new(get("--out")?);
    fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    for (name, text) in [
        ("steps.tsv", lines(&plan.steps, from)),
        ("body.md", plan.body.clone()),
        ("summary.md", summary(&plan)),
        ("outputs", outputs(&plan)),
    ] {
        fs::write(out.join(name), text).map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(())
}

/// The packages of the run are released already: where each is.
fn tagged(input: &Input<'_>) -> Result<Plan, String> {
    let places = places(input);
    let mut plan = Plan::default();
    for package in &input.packages {
        let version = &input.versions[package.name];
        let place = places
            .get(&(package.name, number(version)))
            .ok_or_else(|| {
                format!(
                    "no release of GitHub has {} {version}: there is nothing to compare it with",
                    package.name
                )
            })?;
        plan.released.push(package.name);
        plan.place.insert(package.name, place.clone());
    }
    Ok(plan)
}

/// The links of the repository to a release of one package that does not
/// exist: from 1.4.0 of the libraries on, there is one for all. And what
/// `C_TAGS` says that cannot be.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let listed = output(
        "git",
        &["grep", "-nIE", "releases/(tag|download)/[a-z]"],
        root,
    )?;
    for line in listed.lines() {
        for after in line.split("releases/").skip(1) {
            let after = after
                .trim_start_matches("tag/")
                .trim_start_matches("download/");
            let of = PACKAGES.iter().find_map(|package| {
                let rest = after.strip_prefix(package.tag_prefix)?;
                let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '.'));
                let version = rest[..end.unwrap_or(rest.len())].trim_end_matches('.');
                (numbers(version)? > number(last_alone(package.name))).then_some((package, version))
            });
            if let Some((package, version)) = of {
                let place = line.splitn(3, ':').take(2).collect::<Vec<_>>().join(":");
                found.push(format!(
                    "{place}: there is no release {}: {} {version} is in one of KMIPKit, \
                     releases/tag/vX.Y.Z or releases/download/vX.Y.Z/<file> (docs/releases.md)",
                    package.tag(version),
                    package.name
                ));
            }
        }
    }
    let mut highest = (0, 0, 0);
    for package in PACKAGES.iter().filter(|package| is_library(package.name)) {
        highest = highest.max(number(&package.version(root)?));
    }
    for (library, file, prefix) in &C_TAGS {
        let package = by_name(library);
        let version = package.version(root)?;
        let text = fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"))?;
        let stated = from_line(&text, prefix).unwrap_or_default();
        let right = match of_kmipkit(&stated) {
            Some(release) => (number(&version)..=highest).contains(&release),
            None => {
                stated == package.tag(&version)
                    && number(&version) <= number(last_alone(package.name))
            }
        };
        if !right {
            found.push(format!(
                "{file}: `{prefix}` says `{stated}`: it is the release of KMIPKit that has \
                 {library} {version}, v{} if it is released now",
                dotted(highest)
            ));
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::sboms;

    /// GitHub: what the steps do to it.
    #[derive(Clone, Default, PartialEq, Debug)]
    struct World {
        releases: Vec<Release>,
        tags: BTreeMap<String, String>,
        texts: BTreeMap<String, String>,
        latest: String,
    }

    /// A run of the workflow: its minute, its commit, the packages it
    /// releases and the others of its commit, and what its build gives.
    #[derive(Clone)]
    struct Run {
        minute: u32,
        sha: &'static str,
        packages: Vec<&'static str>,
        versions: BTreeMap<String, String>,
        build: &'static str,
    }

    const EVERY: [&str; 6] = ["1.3.1", "1.4.0", "1.4.1", "1.4.2", "1.5.0", "1.1.1"];

    /// The changelog of a package at a revision: the sections of `EVERY`. And
    /// the page of the upgrade to 1.4.2, the one version that has it.
    fn show(_: &str, file: &str) -> Option<String> {
        if file == "docs/upgrading-to-1.4.2.md" {
            return Some("# Upgrading\n".into());
        }
        let package = PACKAGES.iter().find(|package| package.changelog == file)?;
        let mut text = String::from("# Changelog\n\n## [Unreleased]\n\n");
        for version in EVERY {
            write!(
                text,
                "## [{version}] - 2027-01-02\n\n### Added\n\n- {} brings {version}.\n\n",
                package.name
            )
            .unwrap();
        }
        Some(text)
    }

    impl Run {
        fn plan(&self, world: &World) -> Result<Plan, String> {
            let now = format!("2027-01-02T03:{:02}:00Z", self.minute);
            let mut files = BTreeMap::new();
            for name in &self.packages {
                let version = &self.versions[*name];
                let own = [format!("{name}-{version}.zip"), sums_file(name, version)];
                let own = own.map(|file| {
                    let digest = format!("sha256:{file} {}", self.build);
                    (file, digest)
                });
                files.insert((*name).to_string(), own.to_vec());
            }
            plan(&Input {
                repo: "o/r",
                sha: self.sha,
                now: &now,
                packages: self.packages.iter().map(|name| by_name(name)).collect(),
                versions: self.versions.clone(),
                files,
                releases: world.releases.clone(),
                tags: world.tags.clone(),
                show: &show,
                dry_run: false,
            })
        }

        /// Does the first `count` things of `plan`, a file at a time.
        fn carry_out(&self, plan: &Plan, count: usize, world: &mut World) {
            let mut steps = Vec::new();
            for step in &plan.steps {
                match step {
                    Step::Upload(tag, again, files) => steps.extend(
                        files
                            .iter()
                            .map(|file| Step::Upload(tag.clone(), *again, vec![file.clone()])),
                    ),
                    step => steps.push(step.clone()),
                }
            }
            for step in steps.into_iter().take(count) {
                let at = |world: &World, tag: &str| {
                    world.releases.iter().position(|r| r.tag == tag).unwrap()
                };
                match step {
                    Step::Create(tag, title) => {
                        assert_eq!(title, format!("KMIPKit {}", &tag[1..]));
                        assert!(world.releases.iter().all(|release| release.tag != tag));
                        world.releases.push(Release {
                            tag,
                            draft: true,
                            ..Release::default()
                        });
                    }
                    Step::Upload(tag, again, files) => {
                        let at = at(world, &tag);
                        let release = &mut world.releases[at];
                        let (path, label) = files[0].clone();
                        let name = path.rsplit('/').next().unwrap().to_string();
                        let there = release.assets.iter().position(|asset| asset.name == name);
                        assert_eq!(there.is_some(), again, "{name}");
                        assert!(release.draft || !again, "{name}");
                        if let Some(there) = there {
                            release.assets.remove(there);
                        }
                        release.assets.push(Asset {
                            label,
                            digest: format!("sha256:{name} {}", self.build),
                            name,
                            created: format!("2027-01-02T03:{:02}:10Z", self.minute),
                        });
                    }
                    Step::Tag(tag) => {
                        let before = world.tags.insert(tag, self.sha.to_string());
                        assert_eq!(before, None);
                    }
                    Step::Publish(tag, latest) => {
                        let at = at(world, &tag);
                        assert!(world.releases[at].draft);
                        world.releases[at].draft = false;
                        world.releases[at].published =
                            format!("2027-01-02T03:{:02}:30Z", self.minute);
                        world.texts.insert(tag.clone(), plan.body.clone());
                        if latest {
                            world.latest = tag;
                        }
                    }
                    Step::Edit(tag) => {
                        assert!(!world.releases[at(world, &tag)].draft);
                        world.texts.insert(tag, plan.body.clone());
                    }
                }
            }
        }

        /// The run, whole; and cut after each thing it does and started
        /// again, which must end the same.
        fn release(&self, world: &mut World) -> Plan {
            let before = world.clone();
            let first = self.plan(world).unwrap();
            self.carry_out(&first, usize::MAX, world);
            for release in &mut world.releases {
                release.assets.sort_by(|a, b| a.name.cmp(&b.name));
            }
            for count in 0.. {
                let mut cut = before.clone();
                self.carry_out(&first, count, &mut cut);
                let whole = cut.texts == world.texts && cut.latest == world.latest;
                let half = cut.releases.iter().any(|release| release.draft);
                let again = self.plan(&cut).unwrap();
                assert_eq!(again.target, first.target, "cut after {count}");
                assert_eq!(again.released, first.released, "cut after {count}");
                assert_eq!(again.place, first.place, "cut after {count}");
                self.carry_out(&again, usize::MAX, &mut cut);
                for release in &mut cut.releases {
                    release.assets.sort_by(|a, b| a.name.cmp(&b.name));
                }
                assert_eq!(cut, *world, "cut after {count}");
                if whole && !half && count > 0 {
                    break;
                }
            }
            first
        }
    }

    fn versions(of: &[(&str, &str)]) -> BTreeMap<String, String> {
        let mut found: BTreeMap<_, _> = PACKAGES
            .iter()
            .map(|package| (package.name.to_string(), "1.4.0".to_string()))
            .collect();
        found.insert("probe".into(), "1.1.1".into());
        for (name, version) in of {
            found.insert((*name).into(), (*version).into());
        }
        let go = found["go"].clone();
        found.insert("go/otel".into(), go);
        found
    }

    /// GitHub after KMIPKit 1.4.0, which has every package but Node.js's,
    /// still in a release of its own.
    fn first() -> (World, Plan) {
        let mut world = World::default();
        for (tag, commit) in [("node-v1.3.0", "old"), ("java-v1.3.0", "old")] {
            world.tags.insert(tag.into(), commit.into());
            world.releases.push(Release {
                tag: tag.into(),
                ..Release::default()
            });
        }
        let run = Run {
            minute: 1,
            sha: "aaa",
            packages: PACKAGES
                .iter()
                .map(|package| package.name)
                .filter(|name| *name != "node")
                .collect(),
            versions: versions(&[]),
            build: "1",
        };
        let plan = run.release(&mut world);
        (world, plan)
    }

    fn run(minute: u32, sha: &'static str, of: &[(&'static str, &str)]) -> Run {
        Run {
            minute,
            sha,
            packages: of.iter().map(|(name, _)| *name).collect(),
            versions: versions(of),
            build: "1",
        }
    }

    /// The row of a package in the table of its language or group.
    fn row<'a>(text: &'a str, group: &str, name: &str) -> &'a str {
        let table = text.split_once(&format!("# {group}\n\n| Package |"));
        let mut rows = table.map_or("", |(_, table)| table).lines();
        let found = rows
            .by_ref()
            .take_while(|line| !line.is_empty())
            .find(|line| line.starts_with(&format!("| [{name}]")));
        found.unwrap_or_else(|| panic!("no {name} of {group} in:\n{text}"))
    }

    fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
        text.split_once(start).unwrap().1.split_once(end).unwrap().0
    }

    #[test]
    fn the_first_release_has_every_package_and_no_updates() {
        let (world, plan) = first();
        assert_eq!(plan.target, "v1.4.0");
        assert_eq!(world.latest, "v1.4.0");
        // Nobody sees it before it has everything.
        assert!(matches!(plan.steps[0], Step::Create(..)));
        assert_eq!(
            plan.steps.last(),
            Some(&Step::Publish("v1.4.0".into(), true))
        );
        for tag in [
            "java-v1.4.0",
            "bindings/go/v1.4.0",
            "bindings/go/otel/v1.4.0",
            "bindings/go-agility/v1.4.0",
            "probe-v1.1.1",
        ] {
            assert_eq!(world.tags[tag], "aaa", "{tag}");
        }
        let text = &world.texts["v1.4.0"];
        assert!(text.starts_with("## Install\n"));
        assert!(text.contains("| Python | `pip install kmipkit==1.4.0` ("));
        assert!(text.contains("\n## Updates\n\nNone yet"));
        // A table for each language, and one for each group of the others.
        let tables = between(text, "\n## Libraries\n", "\n## Updates\n");
        let titles: Vec<_> = tables
            .lines()
            .filter(|line| line.starts_with('#'))
            .collect();
        assert_eq!(
            titles.join(", "),
            "### Rust, ### C, ### Java, ### C#, ### C++, ### Python, ### Go, ### Node.js, \
             ## CLI, ## IDE plugins, ## Integrations"
        );
        assert_eq!(
            row(text, "Java", "Library"),
            "| [Library](https://github.com/o/r/blob/java-v1.4.0/docs/java/install.md) | \
             [1.4.0](https://github.com/o/r/blob/java-v1.4.0/bindings/java/CHANGELOG.md) | \
             [Maven Central](https://central.sonatype.com/artifact/io.github.kmipkit/kmipkit/1.4.0) | \
             [zip](https://github.com/o/r/releases/download/v1.4.0/java-1.4.0.zip), \
             [SHA256SUMS](https://github.com/o/r/releases/download/v1.4.0/SHA256SUMS-java-1.4.0) |"
        );
        // Not released now: its last one, where it is.
        assert!(
            row(text, "Node.js", "Library")
                .ends_with("| in [node-v1.3.0](https://github.com/o/r/releases/tag/node-v1.3.0) |")
        );
        let changed = between(text, "## What changed\n", "## The files");
        assert!(changed.contains(
            "### Java, crypto-agility 1.4.0\n\n#### Added\n\n- java-agility brings 1.4.0."
        ));
        assert!(changed.contains("### Profile probe 1.1.1\n"));
        assert!(!changed.contains("node brings"));
    }

    #[test]
    fn a_tool_updates_the_latest_release() {
        let (mut world, _) = first();
        let plan = run(2, "bbb", &[("probe", "1.4.0")]).release(&mut world);
        assert_eq!(plan.target, "v1.4.0");
        assert!(matches!(plan.steps[0], Step::Tag(_)), "{:?}", plan.steps);
        assert_eq!(plan.steps.last(), Some(&Step::Edit("v1.4.0".into())));
        // A higher version of a tool makes no release; and the entry of
        // before stays, below.
        let plan = run(3, "ccc", &[("cli", "1.5.0")]).release(&mut world);
        assert_eq!(plan.target, "v1.4.0");
        assert_eq!(world.latest, "v1.4.0");
        let text = &world.texts["v1.4.0"];
        let updates = between(text, "## Updates\n", "## What changed");
        let cli = updates.find("### 2027-01-02: Command line 1.5.0\n\n#### Added\n\n- cli brings");
        let probe = updates.find("### 2027-01-02: Profile probe 1.4.0\n");
        assert!(cli.unwrap() < probe.unwrap(), "{updates}");
        assert!(row(text, "CLI", "Profile probe").contains("/probe-1.4.0.zip"));
        // What it was made with is there still, in the files and below.
        assert!(text.contains("### Profile probe 1.1.1\n"));
        let files = &world.releases.last().unwrap().assets;
        assert!(files.iter().any(|asset| asset.name == "probe-1.1.1.zip"));
        // A fix of an older line of a tool lowers no row.
        run(4, "ddd", &[("probe", "1.1.2")]).release(&mut world);
        let text = &world.texts["v1.4.0"];
        assert!(row(text, "CLI", "Profile probe").contains("/probe-1.4.0.zip"));
        assert!(text.contains(": Profile probe 1.1.2\n"));
    }

    #[test]
    fn a_library_with_a_higher_number_makes_a_release() {
        let (mut world, _) = first();
        let java = [("java", "1.4.2"), ("probe", "1.4.0")];
        let plan = run(2, "bbb", &java).release(&mut world);
        assert_eq!(plan.target, "v1.4.2");
        assert_eq!(world.latest, "v1.4.2");
        let text = world.texts["v1.4.2"].clone();
        assert!(text.contains("None yet"));
        // With the page of the upgrade, if the version has one.
        assert!(text.contains(
            "## What changed\n\nWhat a program may have to change, and what to do: \
             [upgrading to 1.4.2](https://github.com/o/r/blob/v1.4.2/docs/upgrading-to-1.4.2.md).\n\n### "
        ));
        assert!(!world.texts["v1.4.0"].contains("upgrading"));
        assert!(text.contains("### Java 1.4.2\n") && !text.contains("### Go 1.4.0\n"));
        let elsewhere = "| in [KMIPKit 1.4.0](https://github.com/o/r/releases/tag/v1.4.0) |";
        assert!(row(&text, "Go", "Library").ends_with(elsewhere));
        assert!(row(&text, "Node.js", "Library").contains("releases/tag/node-v1.3.0"));

        // A library whose number is not higher goes in it.
        let old = world.texts["v1.4.0"].clone();
        let plan = run(3, "ccc", &[("go", "1.4.1")]).release(&mut world);
        assert_eq!(plan.target, "v1.4.2");
        assert_eq!(plan.place["go"], "v1.4.2");
        let text = &world.texts["v1.4.2"];
        assert!(text.contains("### 2027-01-02: Go 1.4.1\n"));
        assert!(row(text, "Go", "Library").contains("/v1.4.2/go-1.4.1.zip"));
        assert_eq!(world.texts["v1.4.0"], old);
    }

    #[test]
    fn a_fix_of_an_older_line_is_a_release_of_its_own() {
        let (mut world, _) = first();
        run(2, "bbb", &[("java", "1.5.0"), ("probe", "1.4.0")]).release(&mut world);
        let latest = world.texts["v1.5.0"].clone();
        let plan = run(3, "ccc", &[("java", "1.3.1"), ("node", "1.3.0")]);
        // Only Java: node 1.3.0 is tagged at another commit.
        let plan = plan.release(&mut world);
        assert_eq!(plan.target, "v1.3.1");
        assert_eq!(plan.released, ["java"]);
        assert_eq!(plan.warnings.len(), 1);
        assert_eq!(world.latest, "v1.5.0");
        assert_eq!(world.texts["v1.5.0"], latest);
        let text = &world.texts["v1.3.1"];
        assert!(row(text, "Java", "Library").contains("/v1.3.1/java-1.3.1.zip"));
        // The others as they are at its commit, not the newest.
        assert!(row(text, "CLI", "Profile probe").contains("KMIPKit 1.4.0"));

        // Another package of that line at that number goes in it.
        let mut world_of_c = world.clone();
        world_of_c.tags.insert("c-v1.5.0".into(), "zzz".into());
        let plan = run(4, "ddd", &[("c", "1.3.1"), ("java", "1.3.1")]);
        let plan = plan.release(&mut world_of_c);
        assert_eq!(plan.target, "v1.3.1");
        assert_eq!(world_of_c.latest, "v1.5.0");
        assert!(world_of_c.texts["v1.3.1"].contains(": C 1.3.1\n"));
        // And one of that line with its own number makes its own.
        let plan = run(5, "eee", &[("java", "1.4.1")]).release(&mut world);
        assert_eq!(plan.target, "v1.4.1");
        assert_eq!(world.latest, "v1.5.0");
    }

    /// A run that starts from nothing builds other files: a draft gets them,
    /// a public release keeps the ones it has.
    #[test]
    fn a_build_that_gives_other_files() {
        let (whole, _) = first();
        let mut run = run(1, "aaa", &[("rust", "1.4.0"), ("c", "1.4.0")]);
        let mut world = World::default();
        let plan = run.plan(&world).unwrap();
        run.carry_out(&plan, 4, &mut world);
        run.build = "2";
        let again = run.plan(&world).unwrap();
        run.carry_out(&again, usize::MAX, &mut world);
        let files = &world.releases[0].assets;
        assert_eq!(files.len(), 4);
        assert!(files.iter().all(|asset| asset.digest.ends_with(" 2")));

        // Tagged and half uploaded, in a public one.
        let mut world = whole;
        let mut run = super::tests::run(2, "bbb", &[("probe", "1.4.0")]);
        let plan = run.plan(&world).unwrap();
        run.carry_out(&plan, 2, &mut world);
        run.build = "2";
        let error = run.plan(&world).unwrap_err();
        assert!(
            error.contains("no file of a public release is replaced"),
            "{error}"
        );
        // An upload that broke is no file yet.
        let broken = world.releases.last_mut().unwrap().assets.last_mut();
        broken.unwrap().digest = "broken".into();
        let again = run.plan(&world).unwrap();
        assert!(
            again
                .steps
                .iter()
                .any(|s| matches!(s, Step::Upload(_, true, f) if f.len() == 1))
        );
    }

    #[test]
    fn what_a_draft_of_another_run_has_is_not_made_public() {
        let mut world = World::default();
        let begun = run(1, "aaa", &[("rust", "1.4.0"), ("c", "1.4.0")]);
        let plan = begun.plan(&world).unwrap();
        // Not tagged: the next commit, with the same packages, starts again.
        begun.carry_out(&plan, 3, &mut world);
        let next = run(2, "bbb", &[("rust", "1.4.0"), ("c", "1.4.0")]);
        assert_eq!(next.plan(&world).unwrap().target, "v1.4.0");
        let other = run(2, "bbb", &[("java", "1.4.0")]);
        let error = other.plan(&world).unwrap_err();
        assert!(error.contains("which this run does not release"), "{error}");
        // A higher one is another release.
        let higher = run(2, "bbb", &[("java", "1.5.0")]).plan(&world).unwrap();
        assert_eq!(higher.target, "v1.5.0");
        assert!(higher.warnings[0].contains("v1.4.0 is still a draft"));
        // Tagged in part: only its own run ends it.
        begun.carry_out(&begun.plan(&world).unwrap(), 3, &mut world);
        assert_eq!(world.tags.len(), 1);
        let error = run(2, "bbb", &[("c", "1.4.0")]).plan(&world).unwrap_err();
        assert!(error.contains("whose tags are begun"), "{error}");
    }

    #[test]
    fn a_tool_alone_makes_no_release() {
        let error = run(1, "aaa", &[("probe", "1.4.0")]).plan(&World::default());
        assert!(error.unwrap_err().contains("a library makes it"));
        // What is tagged at another commit is left alone, and says so.
        let (world, _) = first();
        let plan = run(2, "bbb", &[("probe", "1.1.1")]).plan(&world).unwrap();
        assert!(plan.steps.is_empty() && plan.released.is_empty());
        assert_eq!(plan.warnings.len(), 1);
        assert!(summary(&plan).contains("No release is made"));
    }

    /// GitHub refuses a text that is too long: the longest lists are links.
    #[test]
    fn a_long_list_of_changes_is_a_link() {
        let long = |_: &str, file: &str| {
            let times = if file == "bindings/java/CHANGELOG.md" {
                9000
            } else {
                200
            };
            let list = "- what changed\n".repeat(times);
            Some(format!("## [1.4.0] - 2027-01-02\n\n### Added\n\n{list}"))
        };
        let names = ["rust", "java", "go"];
        let files = |name: &&str| {
            let sums = (sums_file(name, "1.4.0"), "sha256:0".to_string());
            ((*name).to_string(), vec![sums])
        };
        let input = Input {
            repo: "o/r",
            sha: "aaa",
            now: "2027-01-02T03:04:05Z",
            packages: names.iter().map(|name| by_name(name)).collect(),
            versions: versions(&[]),
            files: names.iter().map(files).collect(),
            releases: Vec::new(),
            tags: BTreeMap::new(),
            show: &long,
            dry_run: false,
        };
        let text = plan(&input).unwrap().body;
        assert!(text.chars().count() < LIMIT);
        assert!(text.contains(
            "### Java 1.4.0\n\nThe whole list is in [its changelog]\
             (https://github.com/o/r/blob/java-v1.4.0/bindings/java/CHANGELOG.md).\n"
        ));
        assert!(text.contains("### Go 1.4.0\n\n#### Added\n\n- what changed\n"));
    }

    /// A link that is right in the changelog is right in the release.
    #[test]
    fn the_links_of_a_changelog_are_whole() {
        let text = "- `a[0](..)` and [one](../../docs/a.md#b),\n  [two](https://x.y/../z) \
                    and [the\n  last](../c.md).\n";
        let whole = absolute(text, "https://h/blob/t", "crates/k/CHANGELOG.md");
        let expected = "- `a[0](..)` and [one](https://h/blob/t/docs/a.md#b),\n  \
                        [two](https://x.y/../z) and [the\n  \
                        last](https://h/blob/t/crates/c.md).\n";
        assert_eq!(whole, expected);
    }

    /// What Go and CMake download is where they look for it.
    #[test]
    fn the_c_library_is_where_the_bindings_look_for_it() {
        let stated = |file: &str, tag: &str| match file {
            "bindings/cpp/CMakeLists.txt" => Some(format!("{}{tag})\n", C_TAGS[2].2)),
            "bindings/go/cmd/kmipkit-library/main.go" => {
                Some(format!("\t{}\"{tag}\"\n", C_TAGS[0].2))
            }
            _ => None,
        };
        for (tag, right) in [("v1.4.2", true), ("v1.4.0", false)] {
            let show = |_: &str, file: &str| stated(file, tag);
            let sums = |name: &str, version| vec![(sums_file(name, version), String::new())];
            let input = Input {
                repo: "o/r",
                sha: "aaa",
                now: "2027-01-02T03:04:05Z",
                packages: vec![by_name("c"), by_name("java")],
                versions: versions(&[("java", "1.4.2")]),
                files: BTreeMap::from([
                    ("c".to_string(), sums("c", "1.4.0")),
                    ("java".to_string(), sums("java", "1.4.2")),
                ]),
                releases: Vec::new(),
                tags: BTreeMap::new(),
                show: &show,
                dry_run: false,
            };
            assert_eq!(plan(&input).is_ok(), right, "{tag}");
        }
    }

    /// The files of every package are together: no two have a name, in
    /// capitals or not, and two versions of a package have none in common.
    #[test]
    fn no_two_packages_have_a_file_of_one_name() {
        let mut seen = BTreeSet::new();
        for version in ["1.4.0", "1.4.1"] {
            for package in &PACKAGES {
                let mut names = vec![sums_file(package.name, version)];
                for (base, suffix, _) in sboms(package.name) {
                    // The C library inside may be the same one in both.
                    let its = if base.starts_with("kmipkit_") {
                        "1.4.0"
                    } else {
                        version
                    };
                    let name = format!("{base}-{its}{suffix}.cdx.json");
                    names.push(name_in_release(package.name, version, &name));
                }
                if package.name == "kubernetes" {
                    for name in ["crds.yaml", "operator.yaml", "csi-provider.yaml"] {
                        names.push(name_in_release(package.name, version, name));
                    }
                }
                for name in names {
                    assert!(name.contains(version), "{name}");
                    assert!(seen.insert(name.to_lowercase()), "{name}");
                }
            }
        }
        let same = name_in_release("java", "1.4.0", "kmipkit-1.4.0.jar");
        assert_eq!(same, "kmipkit-1.4.0.jar");
        let operator = name_in_release("kubernetes", "1.4.0", "operator.yaml");
        assert_eq!(operator, "kmipkit-kubernetes-1.4.0-operator.yaml");
    }

    #[test]
    fn what_github_says_is_read() {
        let text = "release\tjava-v1.3.0\tfalse\t2026-12-24T00:00:00Z\n\
                    release\tv1.4.0\ttrue\t\n\
                    asset\tjava 1.4.0: a.jar\ta.jar\t2026-12-27T00:00:00Z\tsha256:0\n";
        let found = read_releases(text).unwrap();
        assert_eq!(found.len(), 2);
        assert!(found[1].draft && found[0].assets.is_empty());
        let (package, version) = found[1].assets[0].of().unwrap();
        assert_eq!((package.name, version), ("java", "1.4.0"));
        assert!(read_releases("asset\ta\tb\tc\td\n").is_err());
        assert!(read_releases("what\n").is_err());
        assert_eq!(strings("[\"java\",\"c\"]"), ["java", "c"]);
        assert_eq!(strings("{\"a\":\"1.0.0\"}"), ["a", "1.0.0"]);
        assert!(strings("[]").is_empty());
    }
}
