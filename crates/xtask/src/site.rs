//! Builds the website of the documentation and checks every link of it
//! (`docs/website/README.md`, decision 0030).
//!
//! The pages are the Markdown files of the repository, as they are: this
//! copies them to `target/site/src` at the same paths, so that every
//! relative link between them means on the site what it means on GitHub,
//! writes the sidebar from `docs/website/SUMMARY.md` and has mdBook build
//! `target/site/book`. Then it goes over every page built:
//!
//! - a link to a `README` is a link to the `index.html` mdBook made of it;
//! - the link to edit a page on GitHub names its file from the root of the
//!   repository;
//! - a link to a file of the repository that is not a page (a source file,
//!   a workflow, a directory without a `README`) becomes a link to that
//!   file on GitHub; a directory with a `README` is its `index.html`;
//! - any other link that does not resolve, and any `#anchor` that is not
//!   an `id` of the page it points to, is an error.
//!
//! It fails when a Markdown file of the repository is not in the sidebar,
//! or the sidebar names one that does not exist. Mermaid, which draws the
//! diagrams, is downloaded once at the version and SHA-256 below and kept
//! in `target/site-cache`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::changelog;
use crate::release::{self, PACKAGES};
use crate::search;
use crate::translations::{self, Catalogue};

/// Marks, in a translated page, that some of it is still in English.
const PARTLY: &str = "\n\n<!-- partly translated -->\n";

/// The JSON Schemas the site serves.
const SCHEMAS: &str = "docs/schemas";

/// The mdBook the site is built with; `.github/workflows/docs.yml`
/// installs the same.
const MDBOOK_VERSION: &str = "0.5.4";

/// Mermaid, which draws the diagrams of the pages. The SHA-256 is that of
/// `dist/mermaid.min.js` in the package `mermaid` of npm at this version.
const MERMAID_VERSION: &str = "11.17.2";
const MERMAID_SHA256: &str = "581ed7d74bd9048d0e3a91363927d72ef22942d7722546b27f7cc29e35390eb8";

/// Where a file of the repository that is not a page is linked to.
const REPOSITORY: &str = "https://github.com/garaguv/KMIPKit";
const BRANCH: &str = "main";

/// The first major version published as a versioned documentation line on the
/// website (`/KMIPKit/vX.Y/`).
const MIN_VERSIONED_MAJOR: u64 = 2;

/// Title of the version selector in the top bar.
const VERSION_TITLE: &str = "Version of the documentation";

/// The configuration of the site, from the root of the repository.
pub(crate) const WEBSITE: &str = "docs/website";
/// Where the site is built, from the root of the repository.
const OUT: &str = "target/site";
/// The URL path prefix of the site on GitHub Pages.
const SITE_PATH: &str = "/KMIPKit/";
/// Where the site is published.
const ADDRESS: &str = "https://garaguv.github.io/KMIPKit/";

/// How many languages are built at once: mdBook takes one core and, for these
/// pages, 1.2 GB of memory.
const AT_ONCE: usize = 2;

/// A language of the site. That of the pages, English, is at the root, and
/// has no catalogue; each other one is in a directory with its code.
struct Language {
    code: &'static str,
    name: &'static str,
    catalogue: Option<Catalogue>,
}

impl Language {
    /// The directory of its pages, from the root of the site: `es/`, or
    /// nothing for English.
    fn directory(&self) -> String {
        if self.catalogue.is_some() {
            format!("{}/", self.code)
        } else {
            String::new()
        }
    }
}

/// The languages asked for, or all; English is always the first.
fn languages(root: &Path, args: &[String]) -> Result<Vec<Language>, String> {
    let there = translations::languages(root);
    for arg in args {
        if arg != "en" && !there.iter().any(|(code, _)| code == arg) {
            return Err(format!(
                "`{arg}` is not `en` nor a directory of {}: \
                 `cargo xtask site [en] [<language>...]` builds those, and without any, all",
                translations::DIR
            ));
        }
    }
    let mut languages = vec![Language {
        code: "en",
        name: "English",
        catalogue: None,
    }];
    for (code, name) in there {
        if args.is_empty() || args.iter().any(|arg| arg == code) {
            languages.push(Language {
                code,
                name,
                catalogue: Some(Catalogue::read(root, code)?),
            });
        }
    }
    Ok(languages)
}

/// A released `MAJOR.MINOR` documentation line (`v2.0`, `v2.1`, ...), built
/// from the highest released patch tag `vX.Y.Z` of that line.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReleaseLine {
    /// Directory and version identifier (`v2.0`).
    id: String,
    /// Short label shown in the top bar (`2.0`).
    label: String,
    /// Highest patch version in this line (`2.0.1`).
    patch: String,
    /// Git tag of that patch (`v2.0.1`).
    tag: String,
    /// Commit SHA the tag points to.
    sha: String,
}

/// Options for building one version of the documentation book.
struct BuildOptions {
    version_id: String,
    version_label: String,
    git_ref: String,
    out: PathBuf,
    languages: Vec<String>,
}

pub(crate) fn run(root: &Path, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("lines") => {
            if args.len() > 1 {
                return Err("usage: cargo xtask site lines".into());
            }
            for line in release_lines(root)? {
                println!("{}\t{}\t{}", line.id, line.tag, line.sha);
            }
            Ok(())
        }
        Some("publish") => publish(root, &args[1..]),
        _ => {
            let options = parse_build_options(root, args)?;
            build_book(root, root, &options)?;
            let manifest = if options.version_id == "dev" {
                versions_manifest(&[])?
            } else {
                serde_json::to_string_pretty(&serde_json::json!({
                    "latest": options.version_id,
                    "versions": [
                        {
                            "id": options.version_id,
                            "label": options.version_label,
                            "patch": serde_json::Value::Null,
                            "latest": true,
                        },
                        {
                            "id": "dev",
                            "label": "dev",
                            "patch": serde_json::Value::Null,
                            "latest": false,
                        }
                    ]
                }))
                .map_err(|e| e.to_string())?
            };
            write(&options.out.join("versions.json"), &format!("{manifest}\n"))
        }
    }
}

fn parse_build_options(root: &Path, args: &[String]) -> Result<BuildOptions, String> {
    let mut version_id = "dev".to_string();
    let mut version_label: Option<String> = None;
    let mut git_ref = BRANCH.to_string();
    let mut out = root.join(OUT).join("book");
    let mut languages = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" => {
                i += 1;
                version_id = args
                    .get(i)
                    .ok_or_else(|| {
                        "`--version` expects a version identifier (e.g. `v2.0` or `dev`)"
                            .to_string()
                    })?
                    .clone();
            }
            "--label" => {
                i += 1;
                version_label = Some(
                    args.get(i)
                        .ok_or_else(|| "`--label` expects a label".to_string())?
                        .clone(),
                );
            }
            "--git-ref" => {
                i += 1;
                git_ref = args
                    .get(i)
                    .ok_or_else(|| "`--git-ref` expects a branch or tag".to_string())?
                    .clone();
            }
            "--out" => {
                i += 1;
                let dir = args
                    .get(i)
                    .ok_or_else(|| "`--out` expects a directory".to_string())?;
                out = if Path::new(dir).is_absolute() {
                    PathBuf::from(dir)
                } else {
                    root.join(dir)
                };
            }
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown option `{flag}`; usage: cargo xtask site [--version <id>] [--label <label>] \
                     [--git-ref <ref>] [--out <dir>] [en] [<language>...] | lines | publish ..."
                ));
            }
            lang => languages.push(lang.to_string()),
        }
        i += 1;
    }
    let version_label = version_label.unwrap_or_else(|| {
        if version_id == "dev" {
            "dev".to_string()
        } else {
            version_id.trim_start_matches('v').to_string()
        }
    });
    Ok(BuildOptions {
        version_id,
        version_label,
        git_ref,
        out,
        languages,
    })
}

/// Builds one documentation book from `source_root` into `options.out`, using
/// `cache_root` for the Mermaid cache and scratch build files.
fn build_book(source_root: &Path, cache_root: &Path, options: &BuildOptions) -> Result<(), String> {
    let languages = languages(source_root, &options.languages)?;
    let pages = markdown_files(source_root)?;
    let summary = summary(source_root, &pages)?;
    let mermaid = mermaid(cache_root)?;
    mdbook_version()?;

    // Scratch build directory: target/site/build/<code>.
    let build = cache_root.join(OUT).join("build");
    let book = &options.out;
    for path in [&build, book] {
        if path.exists() {
            fs::remove_dir_all(path)
                .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        }
    }
    if let Some(parent) = book.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    fs::create_dir_all(book).map_err(|e| format!("cannot create {}: {e}", book.display()))?;
    for language in &languages {
        let to = build.join(language.code);
        sources(
            source_root,
            language,
            &pages,
            &summary,
            &options.git_ref,
            &to,
        )?;
        fs::copy(&mermaid, to.join("mermaid.min.js"))
            .map_err(|e| format!("cannot copy Mermaid: {e}"))?;
    }
    for some in languages.chunks(AT_ONCE) {
        std::thread::scope(|scope| {
            let built: Vec<_> = some
                .iter()
                .map(|language| (language, &build))
                .map(|(language, build)| scope.spawn(move || mdbook(&build.join(language.code))))
                .collect();
            built
                .into_iter()
                .try_for_each(|built| built.join().map_err(|_| "mdbook panicked".to_string())?)
        })?;
    }
    for language in &languages {
        join(
            language,
            &pages,
            &build.join(language.code).join("book"),
            book,
        )?;
    }

    let report = links(
        source_root,
        book,
        &languages,
        &options.version_id,
        &options.version_label,
        &options.git_ref,
    )?;
    if !report.broken.is_empty() {
        for problem in &report.broken {
            eprintln!("{problem}");
        }
        return Err(format!(
            "{} broken link(s) in the website; each line above names the page, as \
             a file of the repository, and the link",
            report.broken.len()
        ));
    }
    println!(
        "site ({}): ok ({} pages, in {}; {} links checked, {} of them to files of the repository on \
         GitHub) in {}",
        options.version_id,
        pages.len(),
        languages
            .iter()
            .map(|language| language.code)
            .collect::<Vec<_>>()
            .join(", "),
        report.checked,
        report.to_github,
        book.display()
    );
    Ok(())
}

/// Discovers every released `vX.Y` line (`X >= 2`) from Git tags `vX.Y.Z`,
/// selecting the highest patch `Z` per `X.Y` and ordering newest first.
fn release_lines(root: &Path) -> Result<Vec<ReleaseLine>, String> {
    let output = Command::new("git")
        .args([
            "for-each-ref",
            "--format=%(refname:short)\t%(if)%(*objectname)%(then)%(*objectname)%(else)%(objectname)%(end)",
            "refs/tags/v*",
        ])
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run git for-each-ref: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git for-each-ref failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text =
        String::from_utf8(output.stdout).map_err(|_| "tag output is not UTF-8".to_string())?;
    Ok(select_release_lines(&text))
}

fn select_release_lines(raw_refs: &str) -> Vec<ReleaseLine> {
    let mut per_minor: BTreeMap<(u64, u64), (u64, String, String)> = BTreeMap::new();
    for row in raw_refs.lines() {
        let Some((tag, sha)) = row.trim().split_once('\t') else {
            continue;
        };
        let Some(version) = tag.strip_prefix('v').filter(|v| release::is_version(v)) else {
            continue;
        };
        let Some((major, minor, patch)) = release::numbers(version) else {
            continue;
        };
        if major < MIN_VERSIONED_MAJOR || sha.is_empty() {
            continue;
        }
        let replace = per_minor
            .get(&(major, minor))
            .is_none_or(|(best_patch, _, _)| patch > *best_patch);
        if replace {
            per_minor.insert((major, minor), (patch, tag.to_string(), sha.to_string()));
        }
    }
    per_minor
        .into_iter()
        .rev()
        .map(|((major, minor), (patch, tag, sha))| ReleaseLine {
            id: format!("v{major}.{minor}"),
            label: format!("{major}.{minor}"),
            patch: format!("{major}.{minor}.{patch}"),
            tag,
            sha,
        })
        .collect()
}

/// JSON content of `/KMIPKit/versions.json`.
fn versions_manifest(lines: &[ReleaseLine]) -> Result<String, String> {
    let latest = lines.first().map(|line| line.id.as_str());
    let mut entries = Vec::with_capacity(lines.len() + 1);
    for (index, line) in lines.iter().enumerate() {
        entries.push(serde_json::json!({
            "id": line.id,
            "label": line.label,
            "patch": line.patch,
            "latest": index == 0,
        }));
    }
    entries.push(serde_json::json!({
        "id": "dev",
        "label": "dev",
        "patch": serde_json::Value::Null,
        "latest": false,
    }));
    serde_json::to_string_pretty(&serde_json::json!({
        "latest": latest,
        "versions": entries,
    }))
    .map_err(|e| e.to_string())
}

/// Builds any uncached `vX.Y` release lines (`X >= 2`) from their Git tags and
/// assembles the complete GitHub Pages directory:
/// - `/` serves the latest stable `vX.Y` line (or `dev` before `v2.0.0` exists)
/// - `/vX.Y/` serves each released `MAJOR.MINOR` line
/// - `/dev/` serves `main`
/// - `/versions.json` lists all available versions for the top-bar selector.
fn publish(root: &Path, args: &[String]) -> Result<(), String> {
    let mut dev: Option<PathBuf> = None;
    let mut cache: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut langs = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let resolve_arg = |dir: &str| {
            if Path::new(dir).is_absolute() {
                PathBuf::from(dir)
            } else {
                root.join(dir)
            }
        };
        match args[i].as_str() {
            "--dev" => {
                i += 1;
                dev = Some(resolve_arg(args.get(i).ok_or_else(|| {
                    "`--dev` expects a built dev book directory".to_string()
                })?));
            }
            "--cache" => {
                i += 1;
                cache =
                    Some(resolve_arg(args.get(i).ok_or_else(|| {
                        "`--cache` expects a cache directory".to_string()
                    })?));
            }
            "--out" => {
                i += 1;
                out = Some(resolve_arg(args.get(i).ok_or_else(|| {
                    "`--out` expects an output directory".to_string()
                })?));
            }
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown option `{flag}`; usage: cargo xtask site publish --dev <dir> \
                     --cache <dir> --out <dir> [en] [<language>...]"
                ));
            }
            lang => langs.push(lang.to_string()),
        }
        i += 1;
    }
    let dev = dev.ok_or("usage: cargo xtask site publish --dev <dir> --cache <dir> --out <dir>")?;
    let cache =
        cache.ok_or("usage: cargo xtask site publish --dev <dir> --cache <dir> --out <dir>")?;
    let out = out.ok_or("usage: cargo xtask site publish --dev <dir> --cache <dir> --out <dir>")?;
    if !dev.join("index.html").is_file() {
        return Err(format!(
            "{}: no `index.html`; build `dev` first with `cargo xtask site --version dev --out {}`",
            dev.display(),
            dev.display()
        ));
    }

    let lines = release_lines(root)?;
    fs::create_dir_all(&cache).map_err(|e| format!("cannot create {}: {e}", cache.display()))?;

    // Remove stale cached patch builds that were superseded by newer tags.
    let active: HashSet<String> = lines
        .iter()
        .map(|line| format!("{}-{}", line.id, line.sha))
        .collect();
    for entry in
        fs::read_dir(&cache).map_err(|e| format!("cannot read {}: {e}", cache.display()))?
    {
        let path = entry.map_err(|e| e.to_string())?.path();
        let keep = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| active.contains(name));
        if !keep {
            if path.is_dir() {
                fs::remove_dir_all(&path)
                    .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
            } else {
                fs::remove_file(&path)
                    .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
            }
        }
    }

    for line in &lines {
        let cached = cache.join(format!("{}-{}", line.id, line.sha));
        if cached.join("index.html").is_file() {
            println!(
                "site ({}): using cached build of {} ({})",
                line.id, line.tag, line.sha
            );
            continue;
        }
        build_tag_in_worktree(root, line, &langs, &cached)?;
    }

    assemble_site(&dev, &cache, &lines, &out)
}

fn build_tag_in_worktree(
    root: &Path,
    line: &ReleaseLine,
    langs: &[String],
    cached: &Path,
) -> Result<(), String> {
    let worktree = root.join(OUT).join("worktree");
    if worktree.exists() {
        let _ = Command::new("git")
            .args(["worktree", "remove", "--force"])
            .arg(&worktree)
            .current_dir(root)
            .status();
        if worktree.exists() {
            fs::remove_dir_all(&worktree)
                .map_err(|e| format!("cannot remove {}: {e}", worktree.display()))?;
        }
    }
    let status = Command::new("git")
        .args(["worktree", "add", "--force", "--detach"])
        .arg(&worktree)
        .arg(&line.tag)
        .current_dir(root)
        .status()
        .map_err(|e| format!("cannot run git worktree add for {}: {e}", line.tag))?;
    if !status.success() {
        return Err(format!("git worktree add failed for {}", line.tag));
    }
    let options = BuildOptions {
        version_id: line.id.clone(),
        version_label: line.label.clone(),
        git_ref: line.tag.clone(),
        out: cached.to_path_buf(),
        languages: langs.to_vec(),
    };
    let result = build_book(&worktree, root, &options);
    let _ = Command::new("git")
        .args(["worktree", "remove", "--force"])
        .arg(&worktree)
        .current_dir(root)
        .status();
    result
}

/// Copies the root version, `/dev/` and every `/vX.Y/` into `out`, and writes
/// `versions.json`.
fn assemble_site(
    dev: &Path,
    cache: &Path,
    lines: &[ReleaseLine],
    out: &Path,
) -> Result<(), String> {
    if out.exists() {
        fs::remove_dir_all(out).map_err(|e| format!("cannot remove {}: {e}", out.display()))?;
    }
    fs::create_dir_all(out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;

    let root_source = match lines.first() {
        Some(latest) => cache.join(format!("{}-{}", latest.id, latest.sha)),
        None => dev.to_path_buf(),
    };
    copy_book(&root_source, out, "")?;
    copy_book(dev, &out.join("dev"), "dev/")?;
    for line in lines {
        let cached = cache.join(format!("{}-{}", line.id, line.sha));
        copy_book(&cached, &out.join(&line.id), &format!("{}/", line.id))?;
    }
    let manifest = versions_manifest(lines)?;
    write(&out.join("versions.json"), &format!("{manifest}\n"))?;
    println!(
        "site publish: ok (root: {}, {} release line(s), dev) in {}",
        lines.first().map_or("dev", |line| line.id.as_str()),
        lines.len(),
        out.display()
    );
    Ok(())
}

/// Copies a built book directory `from` to `to`, adjusting root-anchored
/// `<base href="/KMIPKit/...">` in `404.html` and `<link rel="alternate">`
/// addresses when `subprefix` is non-empty (`"dev/"`, `"v2.0/"`).
fn copy_book(from: &Path, to: &Path, subprefix: &str) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|e| format!("cannot create {}: {e}", to.display()))?;
    let mut files = Vec::new();
    files_in(from, "", &mut files)?;
    for relative in files {
        if relative == "versions.json" {
            continue;
        }
        let src = from.join(&relative);
        let dst = to.join(&relative);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        if !subprefix.is_empty() && relative.ends_with(".html") {
            let html = fs::read_to_string(&src)
                .map_err(|e| format!("cannot read {}: {e}", src.display()))?;
            let rewritten = rewrite_html_prefix(&html, relative.ends_with("404.html"), subprefix);
            write(&dst, &rewritten)?;
        } else {
            fs::copy(&src, &dst)
                .map_err(|e| format!("cannot copy {} to {}: {e}", src.display(), dst.display()))?;
        }
    }
    Ok(())
}

fn rewrite_html_prefix(html: &str, is_404: bool, subprefix: &str) -> String {
    let mut out = if is_404 {
        html.replace(
            &format!("<base href=\"{SITE_PATH}"),
            &format!("<base href=\"{SITE_PATH}{subprefix}"),
        )
    } else {
        html.to_string()
    };
    let old_alt = format!("href=\"{ADDRESS}");
    let new_alt = format!("href=\"{ADDRESS}{subprefix}");
    if out.contains("<link rel=\"alternate\"") && out.contains(&old_alt) {
        out = out
            .lines()
            .map(|line| {
                if line.contains("<link rel=\"alternate\"") {
                    line.replace(&old_alt, &new_alt)
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        if html.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// Writes in `to` what mdBook makes the pages of a language from.
fn sources(
    root: &Path,
    language: &Language,
    pages: &[String],
    summary: &str,
    git_ref: &str,
    to: &Path,
) -> Result<(), String> {
    let read = |file: &str| {
        fs::read_to_string(root.join(file)).map_err(|e| format!("cannot read {file}: {e}"))
    };
    for page in pages {
        let file = to.join("src").join(page);
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let text = match &language.catalogue {
            None => read(page)?,
            // It is in the sidebar, which leads to it in English: `join` takes
            // this one out.
            Some(_) if translations::english_only(page) => String::new(),
            Some(catalogue) => {
                let english = read(page)?;
                let mut text = catalogue.translate(&english);
                if !catalogue.whole(&english) {
                    text.push_str(PARTLY);
                }
                text
            }
        };
        write(&file, &text)?;
    }
    let mut book = read(&format!("{WEBSITE}/book.toml"))?;
    let mut sidebar = summary.to_string();
    if let Some(catalogue) = &language.catalogue {
        sidebar = catalogue.sidebar(summary);
        let code = language.code;
        for (english, here) in [
            ("language = \"en\"", format!("language = \"{code}\"")),
            ("/KMIPKit/\"", format!("/KMIPKit/{code}/\"")),
            (
                "/edit/main/{path}",
                format!("/tree/{git_ref}/{}/{code}", translations::DIR),
            ),
        ] {
            if book.matches(english).count() != 1 {
                return Err(format!("{WEBSITE}/book.toml: not once in it: `{english}`"));
            }
            book = book.replace(english, &here);
        }
    }
    write(&to.join("src/SUMMARY.md"), &sidebar)?;
    write(&to.join("book.toml"), &book)?;
    for file in [
        "mermaid-init.js",
        "languages.js",
        "languages.css",
        "versions.js",
    ] {
        let asset = root.join(WEBSITE).join(file);
        if file == "versions.js" && !asset.is_file() {
            continue;
        }
        fs::copy(&asset, to.join(file))
            .map_err(|e| format!("cannot copy {WEBSITE}/{file}: {e}"))?;
    }
    if language.catalogue.is_some() {
        return Ok(());
    }
    // What waits in docs/changes is on the page of each changelog, as gathered.
    let changes = changelog::changes(root).map_err(|wrong| wrong.join("\n"))?;
    for file in PACKAGES.iter().map(|package| package.changelog) {
        if changelog::waits(&changes, file) {
            let text = fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"))?;
            write(
                &to.join("src").join(file),
                &changelog::gathered(&text, file, &changes)?,
            )?;
        }
    }
    // The JSON Schemas, which editors read at a stable address
    // (docs/editors.md): mdBook copies what is not a page as it is.
    let schemas = to.join("src").join(SCHEMAS);
    fs::create_dir_all(&schemas)
        .map_err(|e| format!("cannot create {}: {e}", schemas.display()))?;
    for entry in fs::read_dir(root.join(SCHEMAS)).map_err(|e| format!("{SCHEMAS}: {e}"))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if let Some(name) = path
            .file_name()
            .filter(|_| path.extension().is_some_and(|e| e == "json"))
        {
            fs::copy(&path, schemas.join(name))
                .map_err(|e| format!("cannot copy {}: {e}", path.display()))?;
        }
    }
    Ok(())
}

/// Puts what mdBook `built` of a language in its directory of the site. What
/// is there in English as it is here, the scripts and the fonts, is not put
/// again, and neither are the pages that stay in English: `links` makes every
/// link to them lead to the ones in English.
fn join(language: &Language, pages: &[String], built: &Path, book: &Path) -> Result<(), String> {
    if language.catalogue.is_some() {
        for page in pages.iter().filter(|page| translations::english_only(page)) {
            remove(&built.join(html_of(page)))?;
        }
        search::rebuild(built, language.code)?;
        let mut files = Vec::new();
        files_in(built, "", &mut files)?;
        for file in files.iter().filter(|file| !file.ends_with(".html")) {
            let here = built.join(file);
            if fs::read(book.join(file)).is_ok_and(|english| fs::read(&here).ok() == Some(english))
            {
                remove(&here)?;
            }
        }
    }
    let to = book.join(language.directory());
    fs::rename(built, &to).map_err(|e| format!("cannot move to {}: {e}", to.display()))
}

fn remove(path: &Path) -> Result<(), String> {
    fs::remove_file(path).map_err(|e| format!("cannot remove {}: {e}", path.display()))
}

/// The page mdBook makes of a file of the repository.
fn html_of(page: &str) -> String {
    match page.strip_suffix("README.md") {
        Some(directory) => format!("{directory}index.html"),
        None => format!("{}.html", page.trim_end_matches(".md")),
    }
}

/// The pages of the site, in the order of the sidebar.
pub(crate) fn pages(root: &Path) -> Result<Vec<String>, String> {
    let summary = summary(root, &markdown_files(root)?)?;
    let targets = summary.split("](").skip(1);
    Ok(targets
        .filter_map(|rest| rest.split(')').next())
        .filter(|page| !page.is_empty())
        .map(str::to_string)
        .collect())
}

/// The Markdown files of the repository that are pages of the site: those
/// git knows of or would add, but not the templates of `.github`, the
/// instructions of `.claude` for Claude Code, the changes that wait for a
/// release, the glossaries of the translators, nor the sidebar itself. Sorted,
/// with `/` between components.
fn markdown_files(root: &Path) -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "*.md",
        ])
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git ls-files failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let listed = String::from_utf8(output.stdout).map_err(|_| "a path is not UTF-8".to_string())?;
    let summary = format!("{WEBSITE}/SUMMARY.md");
    let mut pages: BTreeSet<String> = BTreeSet::new();
    for path in listed.split('\0').filter(|p| !p.is_empty()) {
        // A file deleted but not yet committed is still listed.
        if path.starts_with(".github/")
            || path.starts_with(".claude/")
            || path.starts_with(translations::DIR)
            || path.starts_with(changelog::CHANGES)
            || path == "docs/languages.md"
            || path == summary
            || !root.join(path).is_file()
        {
            continue;
        }
        pages.insert(path.to_string());
    }
    Ok(pages.into_iter().collect())
}

/// `docs/website/SUMMARY.md` with every link made relative to the root of
/// the repository, which is the source of the book. Fails when a page is
/// missing from it, or it names one that is not a page.
fn summary(root: &Path, pages: &[String]) -> Result<String, String> {
    let path = format!("{WEBSITE}/SUMMARY.md");
    let text =
        fs::read_to_string(root.join(&path)).map_err(|e| format!("cannot read {path}: {e}"))?;
    let mut out = String::with_capacity(text.len());
    let mut named: HashMap<String, usize> = HashMap::new();
    let mut problems = Vec::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find("](") {
        let (before, after) = rest.split_at(at + 2);
        out.push_str(before);
        let end = after
            .find(')')
            .ok_or_else(|| format!("{path}: a link is not closed"))?;
        let target = &after[..end];
        match resolve(WEBSITE, target) {
            // A heading with pages under it and none of its own.
            _ if target.is_empty() => {}
            Some(page) => {
                out.push_str(&page);
                *named.entry(page).or_default() += 1;
            }
            None => {
                problems.push(format!("{path}: `{target}` is outside the repository"));
                out.push_str(target);
            }
        }
        rest = &after[end..];
    }
    out.push_str(rest);

    let pages: HashSet<&str> = pages.iter().map(String::as_str).collect();
    let mut sorted: Vec<_> = named.iter().collect();
    sorted.sort();
    for (page, times) in sorted {
        if !pages.contains(page.as_str()) {
            problems.push(format!(
                "{path}: `{page}` is not a Markdown file of the repository"
            ));
        }
        if *times > 1 {
            problems.push(format!(
                "{path}: `{page}` is named {times} times; a page is in the sidebar once"
            ));
        }
    }
    let mut missing: Vec<&&str> = pages.iter().filter(|p| !named.contains_key(**p)).collect();
    missing.sort();
    for page in missing {
        problems.push(format!(
            "{path}: `{page}` is not in the sidebar; add it where a reader would look for it"
        ));
    }
    if problems.is_empty() {
        Ok(out)
    } else {
        Err(problems.join("\n"))
    }
}

/// `dir/target`, with `.` and `..` resolved; `None` when it leaves the root.
/// Both are relative to the root, with `/` between components.
pub(crate) fn resolve(dir: &str, target: &str) -> Option<String> {
    let mut parts: Vec<&str> = dir.split('/').filter(|p| !p.is_empty()).collect();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// The path of Mermaid in the cache, downloaded first if it is not there.
fn mermaid(root: &Path) -> Result<std::path::PathBuf, String> {
    let cache = root.join("target/site-cache");
    let file = cache.join(format!("mermaid-{MERMAID_VERSION}.min.js"));
    if file.is_file() && sha256(&file)? == MERMAID_SHA256 {
        return Ok(file);
    }
    fs::create_dir_all(&cache).map_err(|e| format!("cannot create {}: {e}", cache.display()))?;
    let url = format!("https://cdn.jsdelivr.net/npm/mermaid@{MERMAID_VERSION}/dist/mermaid.min.js");
    let partial = cache.join(format!("mermaid-{MERMAID_VERSION}.min.js.part"));
    let status = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--output",
        ])
        .arg(&partial)
        .arg(&url)
        .status()
        .map_err(|e| format!("cannot run curl to download Mermaid from {url}: {e}"))?;
    if !status.success() {
        return Err(format!("cannot download Mermaid from {url}"));
    }
    let got = sha256(&partial)?;
    if got != MERMAID_SHA256 {
        let _ = fs::remove_file(&partial);
        return Err(format!(
            "Mermaid from {url} has SHA-256 {got}, not {MERMAID_SHA256}: not used"
        ));
    }
    fs::rename(&partial, &file).map_err(|e| format!("cannot keep Mermaid: {e}"))?;
    Ok(file)
}

fn sha256(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(&bytes) {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Fails if the mdBook there is is not the version above.
fn mdbook_version() -> Result<(), String> {
    let install = format!("cargo install --locked mdbook@{MDBOOK_VERSION}");
    let version = Command::new("mdbook")
        .arg("--version")
        .output()
        .map_err(|e| format!("cannot run mdbook ({e}); install it with `{install}`"))?;
    let version = String::from_utf8_lossy(&version.stdout);
    if version.trim() != format!("mdbook v{MDBOOK_VERSION}") {
        return Err(format!(
            "the site is built with mdBook {MDBOOK_VERSION}, not `{}`: `{install}`",
            version.trim()
        ));
    }
    Ok(())
}

/// Builds the book in `out` with mdBook.
fn mdbook(out: &Path) -> Result<(), String> {
    let status = Command::new("mdbook")
        .arg("build")
        .arg(out)
        .status()
        .map_err(|e| format!("cannot run mdbook: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("mdbook build failed".into())
    }
}

struct Links {
    checked: usize,
    to_github: usize,
    broken: Vec<String>,
}

/// Puts in every page of `book` what it has for the versions and the languages,
/// and goes over its links: rewrites those that lead to a `README`, to a page
/// that is only in English or to a file of the repository that is not a page,
/// and reports those that lead nowhere.
fn links(
    root: &Path,
    book: &Path,
    languages: &[Language],
    version_id: &str,
    version_label: &str,
    git_ref: &str,
) -> Result<Links, String> {
    let mut files = Vec::new();
    files_in(book, "", &mut files)?;
    // mdBook's page for a missing address is linked from the root of the site
    // and not from where it is.
    files.retain(|file| file.ends_with(".html") && !file.ends_with("404.html"));
    let mut ids: HashMap<String, HashSet<String>> = HashMap::new();
    let mut texts = Vec::with_capacity(files.len());
    let mut report = Links {
        checked: 0,
        to_github: 0,
        broken: Vec::new(),
    };
    for file in files {
        let text =
            fs::read_to_string(book.join(&file)).map_err(|e| format!("cannot read {file}: {e}"))?;
        ids.insert(
            file.clone(),
            attributes(&text, "id").map(|(_, v)| unescape(v)).collect(),
        );
        texts.push((file, text));
    }
    for (file, text) in texts {
        let language = languages[1..]
            .iter()
            .find(|language| file.starts_with(&language.directory()))
            .unwrap_or(&languages[0]);
        let page = &file[language.directory().len()..];
        if ids.get(page) != ids.get(&file) {
            report.broken.push(format!(
                "{}: its anchors in `{}` are not those of the page in English",
                source_of(page),
                language.code
            ));
        }
        let text = with_menus(&text, page, language, languages, version_id, version_label);
        let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        let mut found = Vec::new();
        for name in ["href", "src"] {
            found.extend(attributes(&text, name));
        }
        found.sort_by_key(|(at, _)| *at);
        for (at, raw) in found {
            let value = unescape(raw);
            let Some(new) = check(
                root,
                book,
                &ids,
                &file,
                language,
                dir,
                &value,
                git_ref,
                &mut report,
            ) else {
                continue;
            };
            out.push_str(&text[last..at]);
            out.push_str(&escape(&new));
            last = at + raw.len();
        }
        out.push_str(&text[last..]);
        write(&book.join(&file), &out)?;
    }
    // The sidebar is written by a script too, from the root of the language.
    for language in &languages[1..] {
        let directory = book.join(language.directory());
        for entry in fs::read_dir(&directory).map_err(|e| format!("{}: {e}", language.code))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if !(name.starts_with("toc-") && name.ends_with(".js")) {
                continue;
            }
            let mut text = fs::read_to_string(&path).map_err(|e| format!("{name}: {e}"))?;
            for page in ids
                .keys()
                .filter(|page| translations::english_only(&source_of(page)))
            {
                text = text.replace(&format!("href=\"{page}\""), &format!("href=\"../{page}\""));
            }
            write(&path, &text)?;
        }
    }
    Ok(report)
}

/// The page `page` of `language` with the version selector, and (when more than
/// one language is built) the language menu, search-engine alternate links and
/// translation notice.
fn with_menus(
    text: &str,
    page: &str,
    language: &Language,
    languages: &[Language],
    version_id: &str,
    version_label: &str,
) -> String {
    const BAR: &str = "<div class=\"right-buttons\">";
    // The sidebar for a browser without JavaScript is not in a page.
    if !text.contains(BAR) {
        return text.to_string();
    }
    let depth = format!("{}{page}", language.directory())
        .matches('/')
        .count();
    let up = "../".repeat(depth);
    let of = |text: &'static str| match &language.catalogue {
        Some(catalogue) => escape(catalogue.text(text)),
        None => text.to_string(),
    };
    let version_title = of(VERSION_TITLE);
    let escaped_id = escape(version_id);
    let escaped_label = escape(version_label);
    let version_menu = format!(
        "<details class=\"language-menu version-menu\" id=\"kmipkit-versions\" \
         data-root=\"{up}\" data-version=\"{escaped_id}\">\
         <summary title=\"{version_title}\" aria-label=\"{version_title}: {escaped_label}\">{escaped_label}</summary>\
         <ul><li><a href=\"{up}index.html\" aria-current=\"page\">{escaped_label}</a></li></ul></details>"
    );
    if languages.len() == 1 {
        return text.replacen(BAR, &format!("{BAR}\n{version_menu}"), 1);
    }
    let translated = !translations::english_only(&source_of(page));
    let mut menu = String::new();
    let mut alternates = String::new();
    for other in languages {
        let (code, name, directory) = (other.code, other.name, other.directory());
        let current = if other.code == language.code {
            " aria-current=\"page\""
        } else {
            ""
        };
        // A page that is only in English has no other: the menu leads to the
        // front page of the language.
        let (same, target) = if translated || other.catalogue.is_none() {
            (" rel=\"alternate\"", page)
        } else {
            ("", "index.html")
        };
        let _ = write!(
            menu,
            "<li><a href=\"{up}{directory}{target}\" lang=\"{code}\" hreflang=\"{code}\"{same}{current}>{name}</a></li>"
        );
        if translated {
            let address = page.strip_suffix("index.html").unwrap_or(page);
            let mut alternate = |code: &str| {
                let _ = writeln!(
                    alternates,
                    "<link rel=\"alternate\" hreflang=\"{code}\" href=\"{ADDRESS}{directory}{address}\">"
                );
            };
            alternate(code);
            if other.catalogue.is_none() {
                alternate("x-default");
            }
        }
    }
    let menus = format!(
        "{BAR}\n{version_menu}\n\
         <details class=\"language-menu\" id=\"kmipkit-languages\" data-root=\"{up}\">\
         <summary title=\"{0}\" aria-label=\"{0}: {1}\">{1}</summary><ul>{menu}</ul></details>",
        of(translations::LANGUAGE),
        language.name
    );
    let mut text =
        text.replacen(BAR, &menus, 1)
            .replacen("</head>", &format!("{alternates}</head>"), 1);
    if language.catalogue.is_some() {
        for label in translations::LABELS {
            let here = of(label);
            text = text
                .replace(&format!("=\"{label}\""), &format!("=\"{here}\""))
                .replace(&format!("</svg>{label}</p>"), &format!("</svg>{here}</p>"));
        }
        let english = format!("<a href=\"{up}{page}\" hreflang=\"en\">");
        let mut notice = of(translations::NOTICE)
            .replace('[', &english)
            .replace("](1)", "</a>");
        if text.contains(PARTLY.trim()) {
            notice = format!("{notice} {}", of(translations::PARTLY));
        }
        text = text.replacen(
            "<main>",
            &format!("<main>\n<p class=\"translation-notice\">{notice}</p>"),
            1,
        );
    }
    text
}

/// Checks one link of the page `file`; returns what to write instead when
/// it must change.
#[allow(clippy::too_many_arguments)]
fn check(
    root: &Path,
    book: &Path,
    ids: &HashMap<String, HashSet<String>>,
    file: &str,
    language: &Language,
    dir: &str,
    link: &str,
    git_ref: &str,
    report: &mut Links,
) -> Option<String> {
    // The link to edit the page on GitHub: mdBook names the file from the
    // root of the book, in which the pages are under `src/`.
    let edit = format!("{REPOSITORY}/edit/{BRANCH}/src/");
    if let Some(page) = link.strip_prefix(&edit) {
        if !root.join(page).is_file() {
            report.broken.push(format!(
                "{}: `{link}`: no such file to edit",
                source_of(file)
            ));
        }
        return Some(if git_ref == BRANCH {
            format!("{REPOSITORY}/edit/{BRANCH}/{page}")
        } else {
            format!("{REPOSITORY}/blob/{git_ref}/{page}")
        });
    }
    // Another site, an address of this one from its root, or nothing.
    let scheme = link
        .find(':')
        .is_some_and(|colon| !link[..colon].contains(['/', '#', '?']));
    if link.is_empty() || scheme || link.starts_with('/') {
        return None;
    }
    report.checked += 1;
    let (path, fragment) = link.split_once('#').unwrap_or((link, ""));
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    let fragment = percent_decode(fragment);
    let broken = |report: &mut Links, why: &str| {
        report
            .broken
            .push(format!("{}: `{link}`: {why}", source_of(file)));
    };
    let has_id = |page: &str| {
        fragment.is_empty() || ids.get(page).is_some_and(|ids| ids.contains(&fragment))
    };

    if path.is_empty() {
        if !has_id(file) {
            broken(report, "no such anchor in the page");
        }
        return None;
    }
    let Some(target) = resolve(dir, &percent_decode(path)) else {
        broken(report, "it leads out of the repository");
        return None;
    };

    // A page of the site (a README is the index.html of its directory).
    let page_of = |target: &str| {
        let page = if target.is_empty() {
            "index.html".to_string()
        } else if book.join(target).is_dir() {
            format!("{target}/index.html")
        } else if target.ends_with("README.html") && !book.join(target).is_file() {
            target.replace("README.html", "index.html")
        } else {
            target.to_string()
        };
        book.join(&page).is_file().then_some(page)
    };
    // The same path from the root of the repository, and of the site in
    // English.
    let target_in_english = format!("{target}/")
        .strip_prefix(&language.directory())
        .map_or(target.clone(), |path| {
            path.trim_end_matches('/').to_string()
        });
    let own = page_of(&target);
    let in_english = own.is_none() && language.catalogue.is_some();
    if let Some(page) = own.or_else(|| page_of(&target_in_english)) {
        if page.ends_with(".html") && !has_id(&page) {
            broken(report, "no such anchor in the page it leads to");
        }
        if in_english {
            let mut new = format!("{}{page}", "../".repeat(file.matches('/').count()));
            if let Some((_, fragment)) = link.split_once('#') {
                new.push('#');
                new.push_str(fragment);
            }
            return Some(new);
        }
        if page == target {
            return None;
        }
        // README.html, which mdBook does not make, or a directory: the
        // directory's index.html, so that the link works from a file too.
        let mut new = match path.strip_suffix("README.html") {
            Some(base) => format!("{base}index.html"),
            None => format!("{}/index.html", path.trim_end_matches('/')),
        };
        if let Some((_, fragment)) = link.split_once('#') {
            new.push('#');
            new.push_str(fragment);
        }
        return Some(new);
    }

    // A file of the repository that is not a page: on GitHub. A Markdown
    // file mdBook did not build is named here by its `.html`.
    let target = target_in_english;
    let markdown = target
        .strip_suffix(".html")
        .map(|stem| format!("{stem}.md"));
    let in_repo = markdown.filter(|md| root.join(md).is_file()).or_else(|| {
        root.join(&target)
            .exists()
            .then(|| target.trim_end_matches('/').to_string())
    });
    let Some(in_repo) = in_repo.filter(|p| !p.is_empty() && !p.starts_with("target/")) else {
        broken(report, "no such page or file");
        return None;
    };
    report.to_github += 1;
    let kind = if root.join(&in_repo).is_dir() {
        "tree"
    } else {
        "blob"
    };
    let mut new = format!("{REPOSITORY}/{kind}/{git_ref}/{in_repo}");
    if let Some((_, fragment)) = link.split_once('#') {
        new.push('#');
        new.push_str(fragment);
    }
    Some(new)
}

/// The Markdown file a page of the book was made from, for messages.
fn source_of(page: &str) -> String {
    match page.rsplit_once('/') {
        Some((dir, "index.html")) => format!("{dir}/README.md"),
        None if page == "index.html" => "README.md".to_string(),
        _ => page
            .strip_suffix(".html")
            .map_or(page.to_string(), |stem| format!("{stem}.md")),
    }
}

/// The files under `dir`, relative to the book, with `/`.
fn files_in(book: &Path, dir: &str, out: &mut Vec<String>) -> Result<(), String> {
    let path = book.join(dir);
    let mut entries: Vec<_> = fs::read_dir(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let relative = if dir.is_empty() {
            name.clone()
        } else {
            format!("{dir}/{name}")
        };
        if entry.path().is_dir() {
            files_in(book, &relative, out)?;
        } else {
            out.push(relative);
        }
    }
    Ok(())
}

/// Every ` name="value"` of `html`: where the value starts, and the value
/// as written.
fn attributes<'a>(html: &'a str, name: &str) -> impl Iterator<Item = (usize, &'a str)> + 'a {
    let pattern = format!("{name}=\"");
    let mut from = 0;
    std::iter::from_fn(move || {
        loop {
            let at = from + html[from..].find(&pattern)?;
            let start = at + pattern.len();
            let end = start + html[start..].find('"')?;
            from = end + 1;
            if html[..at].ends_with(|c: char| c.is_ascii_whitespace()) {
                return Some((start, &html[start..end]));
            }
        }
    })
}

/// The text of an attribute's value, its character references decoded.
fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let decoded = rest.find(';').and_then(|end| {
            let entity = &rest[1..end];
            let c = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                    .map_or_else(
                        || entity.strip_prefix('#').and_then(|n| n.parse().ok()),
                        |hex| u32::from_str_radix(hex, 16).ok(),
                    )
                    .and_then(char::from_u32),
            };
            c.map(|c| (c, end))
        });
        match decoded {
            Some((c, end)) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('"', "&quot;")
}

/// `%XX` decoded, as bytes of UTF-8; anything else as it is.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(byte) = text
                .get(i + 1..i + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_relative_paths() {
        assert_eq!(
            resolve("docs/website", "../rust.md").as_deref(),
            Some("docs/rust.md")
        );
        assert_eq!(
            resolve("docs/website", "../../README.md").as_deref(),
            Some("README.md")
        );
        assert_eq!(
            resolve("docs", "./c/../go.md").as_deref(),
            Some("docs/go.md")
        );
        assert_eq!(resolve("docs", "../../x.md"), None);
        assert_eq!(resolve("", "docs/").as_deref(), Some("docs"));
    }

    #[test]
    fn finds_attributes() {
        let html = r#"<a href="a.html#x" data-href="no">t</a><h2 id="x">"#;
        let hrefs: Vec<_> = attributes(html, "href").map(|(_, v)| v).collect();
        assert_eq!(hrefs, ["a.html#x"]);
        let ids: Vec<_> = attributes(html, "id").map(|(_, v)| v).collect();
        assert_eq!(ids, ["x"]);
    }

    #[test]
    fn decodes_references_and_percent() {
        assert_eq!(unescape("a&amp;b&#39;c&#x27;&unknown"), "a&b'c'&unknown");
        assert_eq!(percent_decode("%C3%BCber%2"), "über%2");
    }

    #[test]
    fn names_the_source_of_a_page() {
        assert_eq!(source_of("index.html"), "README.md");
        assert_eq!(source_of("docs/index.html"), "docs/README.md");
        assert_eq!(source_of("docs/rust.html"), "docs/rust.md");
    }

    #[test]
    fn selects_highest_patch_per_minor_from_2_0_on() {
        let refs = "\
v1.6.1\t1111111111111111111111111111111111111111
v2.0.0\t2000000000000000000000000000000000000000
v2.0.2\t2002000000000000000000000000000000000000
v2.0.1\t2001000000000000000000000000000000000000
v2.1.0\t2100000000000000000000000000000000000000
vscode-v2.2.0\t9999999999999999999999999999999999999999
";
        let lines = select_release_lines(refs);
        assert_eq!(
            lines,
            vec![
                ReleaseLine {
                    id: "v2.1".into(),
                    label: "2.1".into(),
                    patch: "2.1.0".into(),
                    tag: "v2.1.0".into(),
                    sha: "2100000000000000000000000000000000000000".into(),
                },
                ReleaseLine {
                    id: "v2.0".into(),
                    label: "2.0".into(),
                    patch: "2.0.2".into(),
                    tag: "v2.0.2".into(),
                    sha: "2002000000000000000000000000000000000000".into(),
                },
            ]
        );
        let json: serde_json::Value =
            serde_json::from_str(&versions_manifest(&lines).unwrap()).unwrap();
        assert_eq!(json["latest"], "v2.1");
        assert_eq!(json["versions"].as_array().unwrap().len(), 3);
        assert_eq!(json["versions"][0]["id"], "v2.1");
        assert_eq!(json["versions"][0]["latest"], true);
        assert_eq!(json["versions"][1]["id"], "v2.0");
        assert_eq!(json["versions"][1]["patch"], "2.0.2");
        assert_eq!(json["versions"][2]["id"], "dev");
    }

    #[test]
    fn rewrites_404_base_and_hreflang_for_subpaths_only() {
        let html_404 = "<head>\n  <base href=\"/KMIPKit/\">\n</head>\n";
        assert_eq!(
            rewrite_html_prefix(html_404, true, "v2.0/"),
            "<head>\n  <base href=\"/KMIPKit/v2.0/\">\n</head>\n"
        );
        let page = "<head>\n<link rel=\"alternate\" hreflang=\"es\" href=\"https://garaguv.github.io/KMIPKit/es/docs/rust.html\">\n</head>\n<body><a href=\"https://garaguv.github.io/KMIPKit/\">site</a></body>\n";
        let rewritten = rewrite_html_prefix(page, false, "dev/");
        assert!(
            rewritten.contains("href=\"https://garaguv.github.io/KMIPKit/dev/es/docs/rust.html\"")
        );
        assert!(rewritten.contains("<a href=\"https://garaguv.github.io/KMIPKit/\">site</a>"));
    }
}
