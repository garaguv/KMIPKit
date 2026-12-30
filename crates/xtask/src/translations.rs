//! The documentation in other languages (`docs/translating.md`, decision
//! 0091).
//!
//! The pages are written in English. Each other language has a directory in
//! `docs/translations`, with its glossary and its catalogues: files `.po` of
//! gettext with every text of the pages, in English and in the language. A
//! text is a paragraph, a heading, an item of a list, a cell of a table, a
//! title of the sidebar or a diagram. The same text is there once, however
//! many pages have it.
//!
//! [`Catalogue::translate`] puts the translations in a page, for
//! `cargo xtask site`: only the texts change, and what has no translation, or
//! one of an English text that has changed since, stays in English.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::ops::Range;
use std::path::Path;

use pulldown_cmark::{CodeBlockKind, Event, LinkType, Options, Parser, Tag, TagEnd};

use crate::{VERSIONS, csv, site};

/// The languages there can be: the code, which names the directory of the
/// catalogues, the address in the site and the `lang` of its pages; and the
/// name the language gives itself. One is published when it has a directory.
pub(crate) const LANGUAGES: [(&str, &str); 9] = [
    ("es", "Español"),
    ("fr", "Français"),
    ("it", "Italiano"),
    ("de", "Deutsch"),
    ("pt-BR", "Português (Brasil)"),
    ("ru", "Русский"),
    ("zh-Hans", "简体中文"),
    ("ja", "日本語"),
    ("ko", "한국어"),
];

/// Where the languages are, from the root of the repository.
pub(crate) const DIR: &str = "docs/translations";

/// The pages that stay in English in every language (decision 0091): a
/// directory of the root, or the end of a path.
const ENGLISH_ONLY: [&str; 22] = [
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "internals.md",
    "crates/kmipkit-probe/tests/",
    "docs/adding-a-server.md",
    "docs/adding-an-operation.md",
    "docs/architecture.md",
    "docs/branching.md",
    "docs/codegen.md",
    "docs/decisions/",
    "docs/interop/",
    "docs/releases.md",
    "docs/testing.md",
    "docs/translating.md",
    "docs/verification-table.md",
    "docs/website/README.md",
    "fuzz/",
    "profiles/",
    "spec/",
    "tests/",
    "vendors/",
];

/// The catalogue of a text, by the pages that have it: the first of these
/// that is in the path of the page. A text of pages of more than one
/// catalogue is in `common`.
const CATALOGUES: [(&str, &str); 30] = [
    ("/operations", "operations"),
    ("agility", "agility"),
    ("docs/rust", "rust"),
    ("crates/kmipkit/", "rust"),
    ("docs/c-abi.md", "c"),
    ("docs/c/", "c"),
    ("crates/kmipkit-ffi/", "c"),
    ("docs/java", "java"),
    ("bindings/java", "java"),
    ("docs/csharp", "csharp"),
    ("bindings/csharp", "csharp"),
    ("docs/cpp", "cpp"),
    ("bindings/cpp", "cpp"),
    ("docs/python", "python"),
    ("bindings/python", "python"),
    ("docs/go", "go"),
    ("bindings/go", "go"),
    ("docs/node", "node"),
    ("bindings/node", "node"),
    ("docs/evaluating", "evaluating"),
    ("docs/performance", "evaluating"),
    ("docs/client-profiles.md", "servers"),
    ("docs/interop.md", "servers"),
    ("docs/probe.md", "servers"),
    ("crates/kmipkit-probe/", "servers"),
    ("docs/profiles", "servers"),
    ("docs/vendor", "servers"),
    ("docs/verifying-your-server.md", "servers"),
    ("verifications/", "servers"),
    ("", "guides"),
];
const COMMON: &str = "common";

/// What a page of the site says that no page of the repository has: the first
/// two are about the page itself, and the others are what mdBook writes, in
/// attributes and as the title of a warning.
pub(crate) const NOTICE: &str =
    "This page is a translation: the one that counts is [the page in English](1).";
pub(crate) const PARTLY: &str = "What is not translated yet is in English.";
pub(crate) const LANGUAGE: &str = "Language of the documentation";
pub(crate) const LABELS: [&str; 16] = [
    "A client library for KMIP, in Rust, C, Java, C#, C++, Python, Go and Node.js.",
    "Toggle Table of Contents",
    "Table of contents",
    "Change theme",
    "Search (`/`)",
    "Search this book ...",
    "Toggle Searchbar",
    "Suggest an edit",
    "Git repository",
    "Previous chapter",
    "Next chapter",
    "Warning",
    "Caution",
    "Important",
    "Note",
    "Tip",
];

pub(crate) fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["update", ref codes @ ..] => update(root, codes),
        ["check"] => {
            let problems = problems(root)?;
            if problems.is_empty() {
                println!("translations: ok ({} languages)", languages(root).len());
                return Ok(());
            }
            Err(format!(
                "{}\n{} problem(s) in the catalogues",
                problems.join("\n"),
                problems.len()
            ))
        }
        ["status"] => status(root),
        ["todo", code, page] => todo(root, code, page, usize::MAX),
        ["todo", code, page, words] => {
            let words = words
                .parse()
                .map_err(|_| format!("`{words}` is not a number of words"))?;
            todo(root, code, page, words)
        }
        ["fill", code, asked, answers] => fill(root, code, Path::new(asked), Path::new(answers)),
        _ => Err(
            "usage: cargo xtask translations update [<language>...] | check | status | \
                  todo <language> <page or catalogue> [<words>] | \
                  fill <language> <file of todo> <file of translations>"
                .into(),
        ),
    }
}

/// The languages with a directory, in the order of [`LANGUAGES`].
pub(crate) fn languages(root: &Path) -> Vec<(&'static str, &'static str)> {
    let mut there = LANGUAGES.to_vec();
    there.retain(|(code, _)| root.join(DIR).join(code).is_dir());
    there
}

pub(crate) fn english_only(page: &str) -> bool {
    ENGLISH_ONLY.iter().any(|name| {
        if name.ends_with('/') {
            page.starts_with(name)
        } else {
            page.ends_with(name)
        }
    })
}

// The texts of a page.

/// A piece of a page that is translated whole.
struct Text {
    at: Range<usize>,
    /// The text as a catalogue has it: in one line, and where each link leads
    /// as a number, `[text](1)`.
    id: String,
    /// Where each link leads.
    links: Vec<String>,
    /// The anchor of a heading that the page gives none.
    anchor: Option<String>,
    /// Whether there is anything to translate, and not only code or numbers.
    words: bool,
}

/// The parser of mdBook, with its options (`mdbook_markdown::new_cmark_parser`).
fn parser(page: &str) -> Parser<'_> {
    Parser::new_ext(
        page,
        Options::ENABLE_TABLES
            | Options::ENABLE_FOOTNOTES
            | Options::ENABLE_STRIKETHROUGH
            | Options::ENABLE_TASKLISTS
            | Options::ENABLE_HEADING_ATTRIBUTES
            | Options::ENABLE_SMART_PUNCTUATION
            | Options::ENABLE_DEFINITION_LIST
            | Options::ENABLE_GFM,
    )
}

/// Whether an event is part of a text, and does not begin or end one.
fn inline(event: &Event<'_>) -> bool {
    match event {
        Event::Start(tag) => matches!(
            tag,
            Tag::Emphasis | Tag::Strong | Tag::Strikethrough | Tag::Link { .. } | Tag::Image { .. }
        ),
        Event::End(tag) => matches!(
            tag,
            TagEnd::Emphasis
                | TagEnd::Strong
                | TagEnd::Strikethrough
                | TagEnd::Link
                | TagEnd::Image
        ),
        Event::Text(_)
        | Event::Code(_)
        | Event::InlineHtml(_)
        | Event::FootnoteReference(_)
        | Event::SoftBreak
        | Event::HardBreak => true,
        _ => false,
    }
}

fn texts(page: &str) -> Vec<Text> {
    let mut found = Vec::new();
    // The text being read: where it is, where its links lead, if it has words.
    let mut run: Option<Range<usize>> = None;
    let mut targets: Vec<Range<usize>> = Vec::new();
    let mut words = false;
    // For each link that is open, where what it shows ends.
    let mut open: Vec<usize> = Vec::new();
    // What the heading being read says, if the page gives it no anchor.
    let mut heading: Option<String> = None;
    let mut anchors = HashSet::new();
    let (mut code, mut diagram) = (false, false);

    for (event, at) in parser(page).into_offset_iter() {
        if code {
            match event {
                Event::Text(_) if diagram => {
                    run = Some(run.map_or(at.clone(), |run| run.start..at.end));
                }
                Event::End(TagEnd::CodeBlock) => {
                    code = false;
                    if let Some(at) = run.take() {
                        found.push(Text {
                            id: page[at.clone()].to_string(),
                            at,
                            links: Vec::new(),
                            anchor: None,
                            words: true,
                        });
                    }
                }
                _ => {}
            }
            continue;
        }
        if inline(&event) {
            match &event {
                Event::Text(text) | Event::Code(text) => {
                    if let Some(heading) = &mut heading {
                        heading.push_str(text);
                    }
                    words |= matches!(event, Event::Text(_)) && text.contains(char::is_alphabetic);
                }
                Event::SoftBreak => {
                    if let Some(heading) = &mut heading {
                        heading.push(' ');
                    }
                }
                Event::Start(Tag::Link { link_type, .. } | Tag::Image { link_type, .. })
                    if *link_type == LinkType::Inline =>
                {
                    open.push(at.start);
                }
                Event::End(TagEnd::Link | TagEnd::Image) => {
                    // An address between angle brackets, or a reference, has
                    // no `](`, and is a part of the text like any other.
                    if page[at.clone()].ends_with(')')
                        && let Some(shown) = open.pop()
                        && let Some(bracket) = page[shown..at.end].find("](")
                    {
                        targets.push(shown + bracket + 2..at.end - 1);
                    }
                }
                _ => {}
            }
            if let (Some(shown), false) = (open.last_mut(), matches!(event, Event::Start(_))) {
                *shown = (*shown).max(at.end);
            }
            run = Some(run.map_or(at.clone(), |run| {
                run.start.min(at.start)..run.end.max(at.end)
            }));
            continue;
        }
        if let Some(mut at) = run.take() {
            // The `\` before a character that would be Markdown is in no event.
            if page[..at.start].ends_with('\\') {
                at.start -= 1;
            }
            targets.sort_by_key(|target| target.start);
            let mut id = String::new();
            let mut links = Vec::new();
            let mut last = at.start;
            for target in targets.drain(..) {
                links.push(one_line(&page[target.clone()]));
                let _ = write!(id, "{}{}", &page[last..target.start], links.len());
                last = target.end;
            }
            id.push_str(&page[last..at.end]);
            let anchor = heading.take().map(|text| anchor(&text, &mut anchors));
            if words || anchor.is_some() {
                found.push(Text {
                    at,
                    id: one_line(&id),
                    links,
                    anchor,
                    words,
                });
            }
        }
        words = false;
        match event {
            Event::Start(Tag::Heading { id: None, .. }) => heading = Some(String::new()),
            Event::Start(Tag::CodeBlock(kind)) => {
                code = true;
                diagram = matches!(kind, CodeBlockKind::Fenced(name) if &*name == "mermaid");
            }
            _ => {}
        }
    }
    found
}

/// A text in one line: without its line breaks, and without what begins each
/// of its lines in a quotation or in an item of a list.
fn one_line(text: &str) -> String {
    let mut lines = text.split('\n');
    let mut out = lines.next().unwrap_or_default().trim_end().to_string();
    for line in lines {
        out.push(' ');
        out.push_str(line.trim_start_matches([' ', '\t', '>']).trim_end());
    }
    out
}

/// The anchor mdBook gives a heading (`id_from_content` and `unique_id` of
/// `mdbook-html`), as GitHub does.
fn anchor(heading: &str, used: &mut HashSet<String>) -> String {
    let base: String = heading
        .trim()
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            c if c.is_alphanumeric() || c == '_' || c == '-' => Some(c),
            c if c.is_whitespace() => Some('-'),
            _ => None,
        })
        .collect();
    let mut anchor = base.clone();
    let mut n = 0;
    while !used.insert(anchor.clone()) {
        n += 1;
        anchor = format!("{base}-{n}");
    }
    anchor
}

/// `text` of a catalogue with `links` in the place of their numbers.
fn with_links(text: &str, links: &[String]) -> String {
    let mut out = String::new();
    let mut last = 0;
    let mut open = Vec::new();
    let mut targets = Vec::new();
    for (event, at) in parser(text).into_offset_iter() {
        match event {
            Event::Start(Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. }) => {
                open.push(dest_url);
            }
            Event::End(TagEnd::Link | TagEnd::Image) => {
                let number = open.pop().and_then(|url| url.parse::<usize>().ok());
                if let Some(link) = number.and_then(|n| links.get(n.checked_sub(1)?)) {
                    let open = text[..at.end].rfind('(').map_or(at.end, |open| open + 1);
                    targets.push((open..at.end - 1, link));
                }
            }
            _ => {}
        }
    }
    targets.sort_by_key(|(at, _)| at.start);
    for (at, link) in targets {
        out.push_str(&text[last..at.start]);
        out.push_str(link);
        last = at.end;
    }
    out.push_str(&text[last..]);
    out
}

// The catalogues.

/// The translations of a language that stand, by their English.
pub(crate) struct Catalogue(HashMap<String, String>);

impl Catalogue {
    pub(crate) fn read(root: &Path, code: &str) -> Result<Self, String> {
        let entries = read(root, code)?.into_values().flatten();
        Ok(Self(
            entries
                .filter(|e| !e.stale && !e.text.is_empty())
                .map(|e| (e.id, e.text))
                .collect(),
        ))
    }

    /// The translation of a text, or the text.
    pub(crate) fn text<'a>(&'a self, id: &'a str) -> &'a str {
        self.0.get(id).map_or(id, String::as_str)
    }

    /// Whether every text of `page` has a translation.
    pub(crate) fn whole(&self, page: &str) -> bool {
        texts(page)
            .iter()
            .all(|text| !text.words || self.0.contains_key(&text.id))
    }

    /// `page` with its translations. A page without any is left as it is, to
    /// the byte; in one with some, every heading has the anchor it has in
    /// English, so that a link to it leads there in every language.
    pub(crate) fn translate(&self, page: &str) -> String {
        self.put(page, true)
    }

    /// The sidebar, `SUMMARY.md`, with its translations: mdBook would show an
    /// anchor in it.
    pub(crate) fn sidebar(&self, summary: &str) -> String {
        self.put(summary, false)
    }

    fn put(&self, page: &str, anchors: bool) -> String {
        let texts = texts(page);
        let of = |text: &Text| self.0.get(&text.id).filter(|_| text.words);
        if texts.iter().all(|text| of(text).is_none()) {
            return page.to_string();
        }
        let mut out = String::with_capacity(page.len() * 2);
        let mut last = 0;
        for text in &texts {
            out.push_str(&page[last..text.at.start]);
            match of(text) {
                Some(translation) => out.push_str(&with_links(translation, &text.links)),
                None => out.push_str(&page[text.at.clone()]),
            }
            if let Some(anchor) = text.anchor.as_ref().filter(|_| anchors) {
                let _ = write!(out, " {{#{anchor}}}");
            }
            last = text.at.end;
        }
        out.push_str(&page[last..]);
        out
    }
}

/// A text of a catalogue and its translation.
#[derive(Clone, Debug, Default, PartialEq)]
struct Entry {
    /// `# `: what the translators say to each other.
    comments: Vec<String>,
    /// `#: `: the first page that has it, in the order of the sidebar.
    page: String,
    /// `#, fuzzy`: its English changed, and the translation is of `previous`.
    stale: bool,
    /// `#| msgid`: the English that was translated.
    previous: String,
    id: String,
    /// Empty when there is no translation.
    text: String,
}

/// The first entry of every catalogue.
fn header(code: &str) -> String {
    format!(
        "Language: {code}\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n"
    )
}

/// Reads a catalogue. It takes what [`print()`] writes, and strings folded in
/// several lines; anything else is an error with its line, because what is
/// skipped here is a translation lost.
fn parse(text: &str) -> Result<Vec<Entry>, String> {
    #[derive(PartialEq)]
    enum In {
        Comments,
        Previous,
        Id,
        Text,
    }
    let mut entries: Vec<Entry> = Vec::new();
    let mut entry = Entry::default();
    let mut part = In::Comments;
    for (n, line) in text.lines().chain([""]).enumerate() {
        let error = |what: &str| format!("line {}: {what}: `{line}`", n + 1);
        if line.is_empty() {
            match part {
                In::Text if entry.id.is_empty() != entries.is_empty() => {
                    return Err(error(
                        "the first text of a catalogue, and only the first, has an empty `msgid`",
                    ));
                }
                In::Text => entries.push(std::mem::take(&mut entry)),
                In::Comments if entry == Entry::default() => {}
                _ => return Err(error("the text above has no `msgstr`")),
            }
            part = In::Comments;
            continue;
        }
        let (field, value) = if let Some(rest) = line.strip_prefix("#| ") {
            if let Some(value) = rest.strip_prefix("msgid ") {
                if part != In::Comments {
                    return Err(error("out of its place"));
                }
                part = In::Previous;
                (&mut entry.previous, value)
            } else if part == In::Previous {
                (&mut entry.previous, rest)
            } else {
                return Err(error("not understood"));
            }
        } else if let Some(comment) = line.strip_prefix('#') {
            if part != In::Comments {
                return Err(error(
                    "a comment inside a text: leave an empty line before it",
                ));
            }
            if let Some(page) = line.strip_prefix("#: ") {
                entry.page = page.to_string();
            } else if line == "#, fuzzy" {
                entry.stale = true;
            } else if line == "#" || line.starts_with("# ") {
                entry.comments.push(comment.trim_start().to_string());
            } else {
                return Err(error("not understood"));
            }
            continue;
        } else if let Some(value) = line.strip_prefix("msgid ") {
            if !matches!(part, In::Comments | In::Previous) {
                return Err(error("out of its place: leave an empty line before it"));
            }
            part = In::Id;
            (&mut entry.id, value)
        } else if let Some(value) = line.strip_prefix("msgstr ") {
            if part != In::Id {
                return Err(error("out of its place"));
            }
            part = In::Text;
            (&mut entry.text, value)
        } else if line.starts_with('"') {
            match part {
                In::Id => (&mut entry.id, line),
                In::Text => (&mut entry.text, line),
                _ => return Err(error("a string that belongs to nothing")),
            }
        } else {
            return Err(error("not understood"));
        };
        field.push_str(&unquote(value).ok_or_else(|| error("not a string between quotes"))?);
    }
    if entries.is_empty() {
        return Err("line 1: an empty catalogue".into());
    }
    Ok(entries)
}

/// The text of a string of a catalogue, or nothing if it is not one.
fn unquote(value: &str) -> Option<String> {
    let inside = value.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inside.len());
    let mut chars = inside.chars();
    while let Some(c) = chars.next() {
        out.push(match c {
            '"' => return None,
            '\\' => match chars.next()? {
                'n' => '\n',
                't' => '\t',
                c @ ('"' | '\\') => c,
                _ => return None,
            },
            c => c,
        });
    }
    Some(out)
}

fn quote(text: &str) -> String {
    let text = text
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\t', "\\t");
    format!("\"{text}\"")
}

/// A catalogue as it is in its file: each string in one line, so that a
/// change of a text is a change of one line.
fn print(code: &str, entries: &[Entry]) -> String {
    let mut out = format!("msgid \"\"\nmsgstr {}\n", quote(&header(code)));
    for entry in entries {
        out.push('\n');
        for comment in &entry.comments {
            let _ = writeln!(out, "{}", format!("# {comment}").trim_end());
        }
        let _ = writeln!(out, "#: {}", entry.page);
        if entry.stale {
            let _ = writeln!(out, "#, fuzzy\n#| msgid {}", quote(&entry.previous));
        }
        let _ = writeln!(
            out,
            "msgid {}\nmsgstr {}",
            quote(&entry.id),
            quote(&entry.text)
        );
    }
    out
}

/// The catalogues of a language by their names, without their headers. The
/// same text twice is an error.
fn read(root: &Path, code: &str) -> Result<BTreeMap<String, Vec<Entry>>, String> {
    let dir = root.join(DIR).join(code);
    let mut catalogues = BTreeMap::new();
    let mut seen: HashMap<String, String> = HashMap::new();
    let mut files: Vec<_> = fs::read_dir(&dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    files.sort_by_key(fs::DirEntry::file_name);
    for file in files {
        let file_name = file.file_name().to_string_lossy().into_owned();
        let path = format!("{DIR}/{code}/{file_name}");
        if file_name == "glossary.md" {
            continue;
        }
        let Some(name) = file_name
            .strip_suffix(".po")
            .filter(|name| *name == COMMON || CATALOGUES.iter().any(|(_, of)| of == name))
        else {
            return Err(format!("{path}: neither a catalogue nor `glossary.md`"));
        };
        let text = fs::read_to_string(file.path()).map_err(|e| format!("{path}: {e}"))?;
        let mut entries = parse(&text).map_err(|e| format!("{path}: {e}"))?;
        entries.remove(0);
        for entry in &entries {
            if let Some(other) = seen.insert(entry.id.clone(), path.clone()) {
                return Err(format!(
                    "{path}: {} is there twice; the other is in {other}",
                    quote(&entry.id)
                ));
            }
        }
        catalogues.insert(name.to_string(), entries);
    }
    Ok(catalogues)
}

fn save(root: &Path, code: &str, name: &str, entries: &[Entry]) -> Result<(), String> {
    let path = root.join(DIR).join(code).join(format!("{name}.po"));
    fs::write(&path, print(code, entries))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Every text of the documentation in English, once, in the order of the
/// sidebar: what a catalogue has to have, by the name of the catalogue.
fn english(root: &Path) -> Result<BTreeMap<String, Vec<Entry>>, String> {
    let summary = format!("{}/SUMMARY.md", site::WEBSITE);
    let mut pages = vec![summary.clone()];
    pages.extend(
        site::pages(root)?
            .into_iter()
            .filter(|page| !english_only(page)),
    );
    let mut found: Vec<(Entry, &str)> = Vec::new();
    let mut at: HashMap<String, usize> = HashMap::new();
    let own = [NOTICE, PARTLY, LANGUAGE].into_iter().chain(LABELS);
    let mut add = |id: String, page: &str| {
        let catalogue = if page == summary {
            COMMON
        } else {
            CATALOGUES
                .iter()
                .find(|(part, _)| page.contains(part))
                .map_or(COMMON, |(_, name)| name)
        };
        if let Some(&at) = at.get(&id) {
            let (_, other): &mut (Entry, &str) = &mut found[at];
            if *other != catalogue {
                *other = COMMON;
            }
            return;
        }
        at.insert(id.clone(), found.len());
        let entry = Entry {
            page: page.to_string(),
            id,
            ..Entry::default()
        };
        found.push((entry, catalogue));
    };
    for text in own {
        add(text.to_string(), &summary);
    }
    for page in &pages {
        let text =
            fs::read_to_string(root.join(page)).map_err(|e| format!("cannot read {page}: {e}"))?;
        for text in texts(&text).into_iter().filter(|text| text.words) {
            add(text.id, page);
        }
    }
    let mut catalogues: BTreeMap<String, Vec<Entry>> = BTreeMap::new();
    for (entry, name) in found {
        catalogues.entry(name.to_string()).or_default().push(entry);
    }
    Ok(catalogues)
}

/// Brings the catalogues of the languages named, or of all, to the English of
/// today: what is new is added without a translation; what changed keeps the
/// translation it had, marked as stale; what is no longer there goes.
fn update(root: &Path, codes: &[&str]) -> Result<(), String> {
    let codes: Vec<&str> = if codes.is_empty() {
        languages(root).into_iter().map(|(code, _)| code).collect()
    } else {
        codes.to_vec()
    };
    let english = english(root)?;
    for code in codes {
        if !LANGUAGES.iter().any(|(known, _)| *known == code) {
            return Err(format!(
                "`{code}` is not a language of LANGUAGES, in crates/xtask/src/translations.rs"
            ));
        }
        let dir = root.join(DIR).join(code);
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        // A language that begins has no glossary yet, nor anybody else at work.
        let _alone = alone(root, code).ok();
        let before = read(root, code)?;
        let after = merge(&english, &before);
        for (name, entries) in &after {
            save(root, code, name, entries)?;
        }
        for name in before.keys().filter(|name| !after.contains_key(*name)) {
            let path = dir.join(format!("{name}.po"));
            fs::remove_file(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        }
    }
    status(root)
}

fn merge(
    english: &BTreeMap<String, Vec<Entry>>,
    before: &BTreeMap<String, Vec<Entry>>,
) -> BTreeMap<String, Vec<Entry>> {
    let had: HashMap<&str, &Entry> = before
        .values()
        .flatten()
        .map(|entry| (entry.id.as_str(), entry))
        .collect();
    let wanted: HashSet<&str> = english.values().flatten().map(|e| e.id.as_str()).collect();
    // The translations whose English is no longer there.
    let gone: Vec<(&Entry, BTreeSet<&str>)> = before
        .values()
        .flatten()
        .filter(|entry| !entry.text.is_empty() && !wanted.contains(entry.id.as_str()))
        .map(|entry| (entry, entry.id.split_whitespace().collect()))
        .collect();
    let mut after = english.clone();
    for entry in after.values_mut().flatten() {
        if let Some(had) = had.get(entry.id.as_str()) {
            entry.comments.clone_from(&had.comments);
            entry.stale = had.stale;
            entry.previous.clone_from(&had.previous);
            entry.text.clone_from(&had.text);
            continue;
        }
        // The most like it, if they share at least six words of each ten.
        let words: BTreeSet<&str> = entry.id.split_whitespace().collect();
        let likeness = |other: &BTreeSet<&str>| {
            20 * words.intersection(other).count() / (words.len() + other.len()).max(1)
        };
        if let Some((like, _)) = gone
            .iter()
            .filter(|(_, other)| likeness(other) >= 6)
            .max_by_key(|(_, other)| likeness(other))
        {
            entry.comments.clone_from(&like.comments);
            entry.stale = true;
            entry
                .previous
                .clone_from(if like.stale { &like.previous } else { &like.id });
            entry.text.clone_from(&like.text);
        }
    }
    after
}

/// How much of each language there is.
fn status(root: &Path) -> Result<(), String> {
    let english = english(root)?;
    let words = |id: &str| id.split_whitespace().count();
    println!(
        "{:10} {:12} {:>7} {:>8} {:>7} {:>8}  words translated",
        "language", "catalogue", "texts", "missing", "stale", "words"
    );
    for (code, _) in languages(root) {
        let entries: HashMap<String, Entry> = read(root, code)?
            .into_values()
            .flatten()
            .map(|entry| (entry.id.clone(), entry))
            .collect();
        let mut all = [0; 5];
        let line = |name: &str, [texts, missing, stale, total, done]: [usize; 5]| {
            println!(
                "{code:10} {name:12} {texts:7} {missing:8} {stale:7} {total:8}  {} %",
                100 * done / total.max(1)
            );
        };
        for (name, texts) in &english {
            let mut sums = [texts.len(), 0, 0, 0, 0];
            for text in texts {
                sums[3] += words(&text.id);
                match entries.get(&text.id) {
                    Some(entry) if entry.stale => sums[2] += 1,
                    Some(entry) if !entry.text.is_empty() => sums[4] += words(&text.id),
                    _ => sums[1] += 1,
                }
            }
            for (all, sum) in all.iter_mut().zip(sums) {
                *all += sum;
            }
            line(name, sums);
        }
        line("all", all);
    }
    Ok(())
}

/// Prints the texts of a page, of a directory or of a catalogue that have no
/// translation, or a stale one, each with a number, up to about `words` words.
fn todo(root: &Path, code: &str, of: &str, words: usize) -> Result<(), String> {
    let catalogues = read(root, code)?;
    let mut page = "";
    let (mut n, mut count) = (0, 0);
    let entries = catalogues.iter().flat_map(|(name, entries)| {
        entries
            .iter()
            .filter(move |entry| name == of || entry.page.starts_with(of))
    });
    for entry in entries.filter(|entry| entry.stale || entry.text.is_empty()) {
        if count >= words {
            break;
        }
        if entry.page != page {
            page = &entry.page;
            println!("\n## {page}");
        }
        if entry.stale {
            println!("## was: {}", folded(&entry.previous));
            println!("## had: {}", folded(&entry.text));
        }
        n += 1;
        count += entry.id.split_whitespace().count();
        println!("[{n}] {}", folded(&entry.id));
    }
    Ok(())
}

/// The lines of a diagram in one, for `todo` and `fill`; and back.
fn folded(text: &str) -> String {
    text.replace('\n', "⏎")
}

fn unfolded(text: &str) -> String {
    text.replace('⏎', "\n")
}

/// The lines `[n] text` of a file. Those that begin with `##`, and the empty
/// ones, are not for it.
fn numbered(path: &Path) -> Result<BTreeMap<usize, String>, String> {
    let file = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut lines = BTreeMap::new();
    for (at, line) in file.lines().enumerate() {
        if line.is_empty() || line.starts_with("##") {
            continue;
        }
        let error = |what| format!("{}:{}: {what}: `{line}`", path.display(), at + 1);
        let (n, text) = line
            .strip_prefix('[')
            .and_then(|line| line.split_once("] "))
            .and_then(|(n, text)| Some((n.parse().ok()?, text)))
            .ok_or_else(|| error("not `[number] text`"))?;
        if lines.insert(n, unfolded(text.trim())).is_some() {
            return Err(error("a number used twice"));
        }
    }
    Ok(lines)
}

/// Held while the catalogues of a language are read and written: several
/// translators fill them at once.
fn alone(root: &Path, code: &str) -> Result<fs::File, String> {
    let glossary = root.join(DIR).join(code).join("glossary.md");
    let file = fs::File::open(&glossary)
        .map_err(|e| format!("cannot open {}: {e}", glossary.display()))?;
    file.lock()
        .map_err(|e| format!("cannot lock {}: {e}", glossary.display()))?;
    Ok(file)
}

/// Puts in the catalogues the translations of what `todo` printed; `=` is the
/// text as it is in English. One that does not agree with its English is
/// reported and not put.
fn fill(root: &Path, code: &str, asked: &Path, answers: &Path) -> Result<(), String> {
    let standard = standard(root)?;
    let asked = numbered(asked)?;
    let mut problems = Vec::new();
    let mut translations = HashMap::new();
    for (n, text) in numbered(answers)? {
        let Some(id) = asked.get(&n) else {
            problems.push(format!("[{n}] was not asked for"));
            continue;
        };
        let text = if text == "=" { id.clone() } else { text };
        let wrong = disagreements(id, &text, &standard);
        if wrong.is_empty() {
            translations.insert(id.clone(), text);
        } else {
            problems.extend(wrong.into_iter().map(|wrong| format!("[{n}] {wrong}")));
        }
    }
    let _alone = alone(root, code)?;
    let mut filled = 0;
    for (name, mut entries) in read(root, code)? {
        let before = filled;
        for entry in &mut entries {
            if let Some(text) = translations.remove(&entry.id) {
                entry.text = text;
                entry.stale = false;
                entry.previous.clear();
                filled += 1;
            }
        }
        if filled > before {
            save(root, code, &name, &entries)?;
        }
    }
    for id in translations.keys() {
        problems.push(format!("not a text of the catalogues: {}", folded(id)));
    }
    println!("{filled} of {} texts filled", asked.len());
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("not filled:\n{}", problems.join("\n")))
    }
}

// What a translation may not change.

/// What is wrong in the catalogues of every language. That a text has no
/// translation, or a stale one, is not wrong.
pub(crate) fn problems(root: &Path) -> Result<Vec<String>, String> {
    let standard = standard(root)?;
    let mut problems = Vec::new();
    if let Ok(dir) = fs::read_dir(root.join(DIR)) {
        for entry in dir {
            let name = entry.map_err(|e| format!("{DIR}: {e}"))?.file_name();
            if !LANGUAGES.iter().any(|(code, _)| name == *code) {
                problems.push(format!("{DIR}/{}: not a language", name.display()));
            }
        }
    }
    for (code, _) in languages(root) {
        if !root.join(DIR).join(code).join("glossary.md").is_file() {
            problems.push(format!("{DIR}/{code}: it has no glossary.md"));
        }
        let catalogues = match read(root, code) {
            Ok(catalogues) => catalogues,
            Err(error) => {
                problems.push(error);
                continue;
            }
        };
        for (name, entries) in catalogues {
            let path = format!("{DIR}/{code}/{name}.po");
            let text = fs::read_to_string(root.join(&path)).map_err(|e| format!("{path}: {e}"))?;
            if text != print(code, &entries) {
                problems.push(format!(
                    "{path}: another program wrote it in its way; `cargo xtask translations \
                     update {code}` writes it as it is kept"
                ));
            }
            for entry in entries.iter().filter(|e| !e.stale && !e.text.is_empty()) {
                for wrong in disagreements(&entry.id, &entry.text, &standard) {
                    problems.push(format!("{path}: {wrong}\n    {}", folded(&entry.id)));
                }
            }
        }
    }
    Ok(problems)
}

/// What has to be the same in a text and in its translation.
#[derive(Default)]
struct Kept {
    code: Vec<String>,
    links: Vec<String>,
    html: Vec<String>,
    blocks: Vec<String>,
    /// What is in italics.
    italics: BTreeSet<String>,
    numbers: BTreeMap<String, usize>,
    /// `|` that is not `\|`: it would end the cell of a table.
    bars: usize,
    /// It is a link with nothing beside it: the sidebar takes no other.
    only_a_link: bool,
}

fn kept(text: &str) -> Kept {
    let mut kept = Kept::default();
    let mut italics: Option<String> = None;
    for (event, at) in parser(text).into_offset_iter() {
        match &event {
            Event::Code(code) => kept.code.push(code.to_string()),
            Event::InlineHtml(html) => kept.html.push(html.to_string()),
            Event::Start(Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. }) => {
                kept.links.push(dest_url.to_string());
                kept.only_a_link |= at == (0..text.len());
            }
            Event::Start(Tag::Emphasis) => italics = Some(String::new()),
            Event::End(TagEnd::Emphasis) => {
                kept.italics.extend(italics.take());
            }
            Event::Text(text) => {
                if let Some(italics) = &mut italics {
                    italics.push_str(text);
                }
                for number in text.split(|c: char| !c.is_ascii_digit()) {
                    if !number.is_empty() {
                        *kept.numbers.entry(number.to_string()).or_default() += 1;
                    }
                }
            }
            _ => {}
        }
        if let Event::Start(tag) = &event
            && !inline(&event)
        {
            kept.blocks.push(format!("{:?}", tag.to_end()));
        }
    }
    kept.code.sort();
    kept.links.sort();
    kept.html.sort();
    kept.bars = text.matches('|').count() - text.matches("\\|").count();
    kept
}

/// The names of the standard that the pages write in italics: the tags and the
/// values of the enumerations and masks, the operations among them.
fn standard(root: &Path) -> Result<HashSet<String>, String> {
    let mut names = HashSet::new();
    for version in VERSIONS {
        for (table, header) in [
            ("tags", &["name", "value"][..]),
            ("enumerations", &["enumeration", "name", "value"][..]),
            ("masks", &["mask", "name", "value"][..]),
        ] {
            let path = format!("spec/{version}/{table}.csv");
            let text = fs::read_to_string(root.join(&path)).map_err(|e| format!("{path}: {e}"))?;
            let rows = csv::read(&text, header).map_err(|e| format!("{path}: {e}"))?;
            // All but the value.
            names.extend(rows.into_iter().flat_map(|mut row| {
                row.pop();
                row
            }));
        }
    }
    Ok(names)
}

fn disagreements(id: &str, text: &str, standard: &HashSet<String>) -> Vec<String> {
    let mut wrong = Vec::new();
    if id.contains('\n') || text.contains('\n') {
        // A diagram: what its lines join is the same, and only the labels
        // are translated.
        let joins = |text: &str| -> Vec<String> {
            let first = |line: &str| line.split_whitespace().next().map(str::to_string);
            text.lines()
                .map(|line| first(line).unwrap_or_default())
                .map(|word| {
                    word.split(['[', '('])
                        .next()
                        .unwrap_or_default()
                        .to_string()
                })
                .collect()
        };
        if joins(id) != joins(text) || id.ends_with('\n') != text.ends_with('\n') {
            wrong.push("its lines are not those of the diagram in English".into());
        }
        return wrong;
    }
    let (english, here) = (kept(id), kept(text));
    let mut same = |what: &str, english: &[String], here: &[String]| {
        if english != here {
            wrong.push(format!(
                "{what} not the same: `{}` in English, `{}` here",
                english.join("`, `"),
                here.join("`, `")
            ));
        }
    };
    same("the code is", &english.code, &here.code);
    same("the links are", &english.links, &here.links);
    same("the HTML is", &english.html, &here.html);
    if english.blocks != here.blocks {
        wrong.push(
            "it is not one paragraph, as in English: a text that begins with a number and \
             a point is a list, unless it is written `5696\\.`"
                .into(),
        );
    }
    for name in english.italics.difference(&here.italics) {
        if !standard.contains(name) {
            continue;
        }
        wrong.push(format!("the name `*{name}*` is not in it"));
    }
    for (number, times) in &english.numbers {
        if here.numbers.get(number).unwrap_or(&0) < times {
            wrong.push(format!("the number {number} is not in it"));
        }
    }
    if english.only_a_link && !here.only_a_link {
        wrong.push("it is only a link in English, and has something beside it here".into());
    }
    if english.bars != here.bars {
        wrong.push("a `|` more or less than the English; in a table it is `\\|`".into());
    }
    wrong
}

#[cfg(test)]
mod tests;
