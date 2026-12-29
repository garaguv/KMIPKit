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

/// The configuration of the site, from the root of the repository.
pub(crate) const WEBSITE: &str = "docs/website";
/// Where the site is built, from the root of the repository.
const OUT: &str = "target/site";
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

pub(crate) fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let languages = languages(root, args)?;
    let out = root.join(OUT);
    let pages = markdown_files(root)?;
    let summary = summary(root, &pages)?;
    let mermaid = mermaid(root)?;
    mdbook_version()?;

    // What each language is built from, and in: target/site/build/<code>.
    let build = out.join("build");
    let book = out.join("book");
    for path in [&build, &book] {
        if path.exists() {
            fs::remove_dir_all(path)
                .map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        }
    }
    for language in &languages {
        let to = build.join(language.code);
        sources(root, language, &pages, &summary, &to)?;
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
            &book,
        )?;
    }

    let report = links(root, &book, &languages)?;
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
        "site: ok ({} pages, in {}; {} links checked, {} of them to files of the repository on \
         GitHub) in {}",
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

/// Writes in `to` what mdBook makes the pages of a language from.
fn sources(
    root: &Path,
    language: &Language,
    pages: &[String],
    summary: &str,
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
                format!("/tree/{BRANCH}/{}/{code}", translations::DIR),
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
    for file in ["mermaid-init.js", "languages.js", "languages.css"] {
        fs::copy(root.join(WEBSITE).join(file), to.join(file))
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

/// Puts in every page of `book` what it has for the languages, and goes over
/// its links: rewrites those that lead to a `README`, to a page that is only
/// in English or to a file of the repository that is not a page, and reports
/// those that lead nowhere.
fn links(root: &Path, book: &Path, languages: &[Language]) -> Result<Links, String> {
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
        let text = with_languages(&text, page, language, languages);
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
            let Some(new) = check(root, book, &ids, &file, language, dir, &value, &mut report)
            else {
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

/// The page `page` of `language` with the menu that leads to the same page in
/// the other languages, the links that say it to search engines and, if it
/// is a translation, the notice of it and what mdBook writes in its language.
fn with_languages(text: &str, page: &str, language: &Language, languages: &[Language]) -> String {
    const BAR: &str = "<div class=\"right-buttons\">";
    // The sidebar for a browser without JavaScript is not in a page.
    if languages.len() == 1 || !text.contains(BAR) {
        return text.to_string();
    }
    let depth = format!("{}{page}", language.directory())
        .matches('/')
        .count();
    let up = "../".repeat(depth);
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
    let of = |text: &'static str| match &language.catalogue {
        Some(catalogue) => escape(catalogue.text(text)),
        None => text.to_string(),
    };
    let menu = format!(
        "{BAR}\n<details class=\"language-menu\" id=\"kmipkit-languages\" data-root=\"{up}\">\
         <summary title=\"{0}\" aria-label=\"{0}: {1}\">{1}</summary><ul>{menu}</ul></details>",
        of(translations::LANGUAGE),
        language.name
    );
    let mut text =
        text.replacen(BAR, &menu, 1)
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
}
