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

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::changelog;
use crate::release::PACKAGES;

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

/// The configuration of the site, from the root of the repository.
const WEBSITE: &str = "docs/website";
/// Where the site is built, from the root of the repository.
const OUT: &str = "target/site";

pub(crate) fn run(root: &Path, args: &[String]) -> Result<(), String> {
    if let Some(arg) = args.first() {
        return Err(format!(
            "unknown argument `{arg}`: `cargo xtask site` takes none"
        ));
    }
    let out = root.join(OUT);
    let pages = markdown_files(root)?;
    let summary = summary(root, &pages)?;

    for dir in ["src", "book"] {
        let path = out.join(dir);
        if path.exists() {
            fs::remove_dir_all(&path)
                .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        }
    }
    for page in &pages {
        let to = out.join("src").join(page);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        fs::copy(root.join(page), &to).map_err(|e| format!("cannot copy {page}: {e}"))?;
    }
    // What waits in docs/changes is on the page of each changelog, as gathered.
    let changes = changelog::changes(root).map_err(|wrong| wrong.join("\n"))?;
    for file in PACKAGES.iter().map(|package| package.changelog) {
        if changelog::waits(&changes, file) {
            let text = fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"))?;
            write(
                &out.join("src").join(file),
                &changelog::gathered(&text, file, &changes)?,
            )?;
        }
    }
    write(&out.join("src/SUMMARY.md"), &summary)?;
    // The JSON Schemas, which editors read at a stable address
    // (docs/editors.md): mdBook copies what is not a page as it is.
    let schemas = out.join("src/docs/schemas");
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
    for file in ["book.toml", "mermaid-init.js"] {
        fs::copy(root.join(WEBSITE).join(file), out.join(file))
            .map_err(|e| format!("cannot copy {WEBSITE}/{file}: {e}"))?;
    }
    fs::copy(mermaid(root)?, out.join("mermaid.min.js"))
        .map_err(|e| format!("cannot copy Mermaid: {e}"))?;

    mdbook(&out)?;
    let book = out.join("book");
    let report = links(root, &book)?;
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
        "site: ok ({} pages; {} links checked, {} of them to files of the repository on \
         GitHub) in {}",
        pages.len(),
        report.checked,
        report.to_github,
        book.display()
    );
    Ok(())
}

/// The Markdown files of the repository that are pages of the site: those
/// git knows of or would add, but not the templates of `.github`, the
/// instructions of `.claude` for Claude Code, the changes that wait for a
/// release, nor the sidebar itself. Sorted, with `/` between components.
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
            || path.starts_with(changelog::CHANGES)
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

/// Builds the book in `out` with mdBook, which must be the version above.
fn mdbook(out: &Path) -> Result<(), String> {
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

/// Goes over every link of every page of `book`, rewrites those that lead
/// to a `README` or to a file of the repository that is not a page, and
/// reports those that lead nowhere.
fn links(root: &Path, book: &Path) -> Result<Links, String> {
    let mut files = Vec::new();
    html_files(book, "", &mut files)?;
    let mut ids: HashMap<String, HashSet<String>> = HashMap::new();
    let mut texts = Vec::with_capacity(files.len());
    for file in files {
        let text =
            fs::read_to_string(book.join(&file)).map_err(|e| format!("cannot read {file}: {e}"))?;
        ids.insert(
            file.clone(),
            attributes(&text, "id").map(|(_, v)| unescape(v)).collect(),
        );
        texts.push((file, text));
    }
    let mut report = Links {
        checked: 0,
        to_github: 0,
        broken: Vec::new(),
    };
    for (file, text) in texts {
        // mdBook's page for a missing address, linked from the root of the
        // site and not from where it is.
        if file == "404.html" {
            continue;
        }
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
            let Some(new) = check(root, book, &ids, &file, dir, &value, &mut report) else {
                continue;
            };
            out.push_str(&text[last..at]);
            out.push_str(&escape(&new));
            last = at + raw.len();
        }
        if last > 0 {
            out.push_str(&text[last..]);
            fs::write(book.join(&file), out).map_err(|e| format!("cannot write {file}: {e}"))?;
        }
    }
    Ok(report)
}

/// Checks one link of the page `file`; returns what to write instead when
/// it must change.
fn check(
    root: &Path,
    book: &Path,
    ids: &HashMap<String, HashSet<String>>,
    file: &str,
    dir: &str,
    link: &str,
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
        return Some(format!("{REPOSITORY}/edit/{BRANCH}/{page}"));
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
    let page = if target.ends_with(".html") {
        let index = match target.rsplit_once('/') {
            Some((parent, "README.html")) => Some(format!("{parent}/index.html")),
            None if target == "README.html" => Some("index.html".to_string()),
            _ => None,
        };
        index
            .filter(|index| book.join(index).is_file())
            .unwrap_or(target.clone())
    } else if target.is_empty() {
        "index.html".to_string()
    } else if book.join(&target).is_dir() {
        format!("{target}/index.html")
    } else {
        target.clone()
    };
    if book.join(&page).is_file() {
        if page.ends_with(".html") && !has_id(&page) {
            broken(report, "no such anchor in the page it leads to");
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
    let mut new = format!("{REPOSITORY}/{kind}/{BRANCH}/{in_repo}");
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

/// The `.html` files under `dir`, relative to the book, with `/`.
fn html_files(book: &Path, dir: &str, out: &mut Vec<String>) -> Result<(), String> {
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
            html_files(book, &relative, out)?;
        } else if name.ends_with(".html") {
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
}
