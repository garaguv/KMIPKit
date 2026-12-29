//! The format of a profile file: one YAML document per profile, as
//! `docs/profiles/format.md` specifies it. `format: 1` is settled: what it
//! accepts today is read the same way for ever (decision 0033).
//!
//! This module reads and checks a file, and nothing else: it knows the
//! names of the settings and their values, and not the library's types.
//! It has no `crate::` path, so that `cargo xtask codegen` uses the same
//! module (by `#[path]`) for the profiles built into the library, and a
//! file the library loads at run time and a built-in one are checked by the
//! same code.
//!
//! The reading is strict, since a file may come from a third party: the
//! YAML is read as a stream of events (`saphyr-parser`), every value is
//! text, and anchors, aliases, tags, a key given twice, a key the format
//! does not have, a second document, a file larger than [`MAX_BYTES`] and
//! a nesting deeper than [`MAX_DEPTH`] are refused before anything else is
//! looked at. Every refusal says the line, the column and the key.
#![allow(dead_code)] // the library and the generator use different parts

use std::fmt;

use saphyr_parser::{Event, Parser, ScanError, Span};

/// The version of the format this module reads: the value of `format:`.
pub const FORMAT: &str = "1";

/// The largest file read, in bytes.
pub const MAX_BYTES: usize = 64 * 1024;

/// The deepest nesting of mappings and lists: the document's mapping, the
/// list of settings, a row, its note.
pub const MAX_DEPTH: usize = 4;

/// The most rows of `settings`, and of `versions`.
pub const MAX_ROWS: usize = 256;

/// The settings a profile can set and the values of each, the standard's
/// first: the names of the client's settings and of the variants of their
/// types, in `snake_case`.
pub const SETTINGS: &[(&str, &[&str])] = &[
    ("tag_names", &["by_name", "hexadecimal"]),
    ("enumeration_names", &["by_name", "hexadecimal"]),
    ("mask_names", &["by_name", "number"]),
    ("extension_names", &["hexadecimal", "by_name"]),
    ("json_numbers", &["number", "hexadecimal"]),
    ("json_date_times", &["text", "hexadecimal"]),
    ("structure_types", &["omitted", "written"]),
    ("xml_namespace", &["omitted", "written"]),
    ("text_reading", &["lenient", "strict"]),
    ("unreadable_attributes", &["fail", "keep"]),
    ("negotiation", &["unreadable_is_refusal", "only_refusals"]),
];

/// What a profile never sets, with why: what a connection is and who the
/// client is belong to the program, and what diagnoses a server to whoever
/// diagnoses it.
pub const NEVER: &[(&str, &str)] = &[
    (
        "identifier_check",
        "a response about another object is a fault whatever the server, and only the program may stop checking it",
    ),
    (
        "keep_unread_answer",
        "what it keeps can hold secrets: keeping it is a decision of whoever diagnoses a server",
    ),
    ("tls", "TLS belongs to the program"),
    ("credential", "who the client is belongs to the program"),
    ("credentials", "who the client is belongs to the program"),
    ("host", "where the server is belongs to the program"),
    ("port", "where the server is belongs to the program"),
    ("path", "where the server is belongs to the program"),
    ("https_path", "where the server is belongs to the program"),
];

/// The values of `identifies.version_from`: where the product's version is
/// in the answer to *Query*.
pub const VERSION_FROM: &[&str] = &["server_version"];

/// A version of a product: `major.minor.patch`.
pub type Version = [u16; 3];

/// A profile file, read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    /// `product`: the product, as people call it.
    pub product: String,
    /// `vendor`: the vendor tables of the product's own items, if any.
    pub vendor: Option<String>,
    /// `identifies`: how the answer to *Query* names the product.
    pub identifies: Option<Identifies>,
    /// `versions`: the versions the profile was prepared for.
    pub versions: Vec<Version>,
    /// `source`: where what it says was measured.
    pub source: String,
    /// `settings`: one row per setting and range of versions.
    pub settings: Vec<Row>,
}

/// How the answer to *Query* names the product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identifies {
    /// *Vendor Identification*, compared without regard to ASCII case.
    pub vendor_identification: String,
    /// *Server Name* of *Server Information*, if it must be this too.
    pub server_name: Option<String>,
    /// *Product Name* of *Server Information*, if it must be this too.
    pub product_name: Option<String>,
    /// Where the version is: one of [`VERSION_FROM`].
    pub version_from: String,
}

/// One row of `settings`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// One of the names of [`SETTINGS`].
    pub setting: String,
    /// One of its values.
    pub value: String,
    /// The first version of the product that needs it.
    pub since: Version,
    /// The last one, if a later one does not.
    pub until: Option<Version>,
    /// Why.
    pub note: Note,
}

impl Row {
    /// Whether the product at `version` needs the row.
    pub fn applies_to(&self, version: Version) -> bool {
        self.since <= version && self.until.is_none_or(|until| version <= until)
    }
}

/// The fields of an `INTEROP` note (`docs/interop.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// When the behaviour was observed, `YYYY-MM-DD`.
    pub date: String,
    /// What the client does with the setting that it would not do without.
    pub change: String,
    /// What the server does.
    pub reason: String,
    /// What the standard says, with the section.
    pub standard: String,
    /// What shows it: a test that runs without the server, or the request
    /// of the probe that measured it.
    pub evidence: String,
}

/// Why a file was refused: where, and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The line, from 1; 0 when the problem is the whole file.
    pub line: usize,
    /// The column, from 1; 0 with no line.
    pub column: usize,
    /// The key the problem is in (`settings[2].value`), or empty.
    pub key: String,
    /// What is wrong.
    pub message: String,
}

impl Problem {
    /// A problem of the whole file, or of a key of it, with no place.
    #[allow(dead_code)] // the generator does not use it
    pub(crate) fn whole(key: &str, message: String) -> Problem {
        Problem {
            line: 0,
            column: 0,
            key: key.to_string(),
            message,
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "line {}, column {}: ", self.line, self.column)?;
        }
        if !self.key.is_empty() {
            write!(f, "{}: ", self.key)?;
        }
        f.write_str(&self.message)
    }
}

/// Where something is in the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Position {
    pub(crate) line: usize,
    pub(crate) column: usize,
}

impl Position {
    fn of(span: Span) -> Position {
        Position {
            line: span.start.line(),
            column: span.start.col() + 1,
        }
    }
}

pub(crate) fn problem(at: Position, key: &str, message: impl Into<String>) -> Problem {
    Problem {
        line: at.line,
        column: at.column,
        key: on_one_line(key),
        message: on_one_line(&message.into()),
    }
}

/// `text`, which may quote the file, with what would break or hide a line
/// escaped: who prints a problem prints one line. Here and not with the
/// codec's, which the generator does not have.
fn on_one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\u{2028}' | '\u{2029}' => out.extend(c.escape_default()),
            c if c.is_control() => out.extend(c.escape_default()),
            c => out.push(c),
        }
    }
    out
}

/// A value of the document: every scalar is text.
#[derive(Debug)]
pub(crate) enum Node {
    Text(String, Position),
    List(Vec<Node>, Position),
    Map(Vec<(String, Position, Node)>, Position),
}

impl Node {
    pub(crate) fn position(&self) -> Position {
        match self {
            Node::Text(_, at) | Node::List(_, at) | Node::Map(_, at) => *at,
        }
    }
}

/// The events of the text, with the checks that do not depend on the
/// format: what YAML has and a profile never needs.
struct Events<'a> {
    parser: Parser<'a, saphyr_parser::StrInput<'a>>,
    /// The deepest nesting of mappings and lists.
    max_depth: usize,
    /// The keys given twice, which do not stop the reading.
    repeated: Vec<Problem>,
}

impl<'a> Events<'a> {
    fn next(&mut self) -> Result<(Event<'a>, Position), Problem> {
        match self.parser.next_event() {
            Some(Ok((event, span))) => {
                let at = Position::of(span);
                match &event {
                    Event::Alias(_) => {
                        return Err(problem(at, "", "aliases (`*name`) are not allowed"));
                    }
                    Event::Scalar(_, _, anchor, tag) => {
                        refuse_anchor_and_tag(at, *anchor, tag.is_some())?;
                    }
                    Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag) => {
                        refuse_anchor_and_tag(at, *anchor, tag.is_some())?;
                    }
                    _ => {}
                }
                Ok((event, at))
            }
            Some(Err(error)) => Err(scan_problem(&error)),
            None => Err(problem(Position::default(), "", "the text ends too soon")),
        }
    }
}

fn refuse_anchor_and_tag(at: Position, anchor: usize, tagged: bool) -> Result<(), Problem> {
    if anchor != 0 {
        return Err(problem(at, "", "anchors (`&name`) are not allowed"));
    }
    if tagged {
        return Err(problem(
            at,
            "",
            "tags (`!name`, `!!str`) are not allowed: every value is text",
        ));
    }
    Ok(())
}

fn scan_problem(error: &ScanError) -> Problem {
    let marker = error.marker();
    Problem {
        line: marker.line(),
        column: marker.col() + 1,
        key: String::new(),
        message: format!("not YAML: {}", error.info()),
    }
}

/// Reads one value, whose first event is `first`, nested at `depth`.
fn node<'a>(
    events: &mut Events<'a>,
    first: (Event<'a>, Position),
    depth: usize,
) -> Result<Node, Problem> {
    let (event, at) = first;
    match event {
        Event::Scalar(text, ..) => Ok(Node::Text(text.into_owned(), at)),
        Event::SequenceStart(..) => {
            if depth >= events.max_depth {
                return Err(problem(at, "", "nested too deep"));
            }
            let mut items = Vec::new();
            loop {
                let next = events.next()?;
                if matches!(next.0, Event::SequenceEnd) {
                    return Ok(Node::List(items, at));
                }
                if items.len() >= MAX_ROWS {
                    return Err(problem(
                        next.1,
                        "",
                        format!("a list has at most {MAX_ROWS} items"),
                    ));
                }
                items.push(node(events, next, depth + 1)?);
            }
        }
        Event::MappingStart(..) => {
            if depth >= events.max_depth {
                return Err(problem(at, "", "nested too deep"));
            }
            let mut entries: Vec<(String, Position, Node)> = Vec::new();
            loop {
                let (key, key_at) = events.next()?;
                let key = match key {
                    Event::MappingEnd => return Ok(Node::Map(entries, at)),
                    Event::Scalar(key, ..) => key.into_owned(),
                    _ => return Err(problem(key_at, "", "a key is a text")),
                };
                let value = events.next()?;
                let value = node(events, value, depth + 1)?;
                if let Some((_, first, _)) = entries.iter().find(|(known, ..)| *known == key) {
                    let why = format!("the key is given twice: line {} has it too", first.line);
                    events.repeated.push(problem(key_at, &key, why));
                    continue;
                }
                entries.push((key, key_at, value));
            }
        }
        _ => Err(problem(at, "", "a value was expected here")),
    }
}

/// The document of `text`: one mapping, nested at most `max_depth` deep.
pub(crate) fn document(text: &str, max_depth: usize) -> Result<Node, Problem> {
    let (node, repeated) = document_and_repeated(text, max_depth)?;
    repeated.into_iter().next().map_or(Ok(node), Err)
}

/// The document of `text`, with the first of each key given twice, and the
/// problem of each of the others: the tables of a vendor say all that is wrong
/// at once (`vendors/format.rs`).
pub(crate) fn document_and_repeated(
    text: &str,
    max_depth: usize,
) -> Result<(Node, Vec<Problem>), Problem> {
    if text.len() > MAX_BYTES {
        return Err(problem(
            Position::default(),
            "",
            format!(
                "the file has {} bytes; it may have at most {MAX_BYTES}",
                text.len()
            ),
        ));
    }
    let mut events = Events {
        parser: Parser::new_from_str(text),
        max_depth,
        repeated: Vec::new(),
    };
    let mut root = None;
    loop {
        let (event, at) = events.next()?;
        match event {
            Event::StreamStart | Event::DocumentEnd | Event::Nothing => {}
            Event::StreamEnd => break,
            Event::DocumentStart(_) => {
                if root.is_some() {
                    return Err(problem(at, "", "the file holds more than one document"));
                }
                let first = events.next()?;
                if matches!(first.0, Event::DocumentEnd) {
                    return Err(problem(first.1, "", "the document is empty"));
                }
                root = Some(node(&mut events, first, 0)?);
            }
            _ => return Err(problem(at, "", "a value was expected here")),
        }
    }
    root.map(|root| (root, events.repeated))
        .ok_or_else(|| problem(Position::default(), "", "the file is empty"))
}

/// Reads and checks the profile in `text`. `vendors` are the names of the
/// vendor tables `vendor:` may name.
pub fn parse(text: &str, vendors: &[&str]) -> Result<File, Problem> {
    let root = document(text, MAX_DEPTH)?;
    let Node::Map(entries, at) = root else {
        return Err(problem(
            root.position(),
            "",
            "a profile is a mapping of keys",
        ));
    };
    let mut map = Fields::new(entries, at, "");
    let format = map.text("format", Need::Required)?.unwrap_or_default();
    if format.0 != FORMAT {
        return Err(problem(
            format.1,
            "format",
            format!(
                "this library reads format {FORMAT}, not {:?} (docs/profiles/format.md)",
                format.0
            ),
        ));
    }
    let product = map.line("product", Need::Required)?.unwrap_or_default();
    if !product.0.chars().any(|c| c.is_ascii_alphanumeric()) {
        return Err(problem(
            product.1,
            "product",
            "the product's name has a letter or a digit",
        ));
    }
    let vendor = map.line("vendor", Need::Optional)?;
    if let Some((vendor, at)) = &vendor
        && !vendors.contains(&vendor.as_str())
    {
        return Err(problem(
            *at,
            "vendor",
            format!(
                "the library has no vendor tables {vendor:?}; it has: {}",
                vendors.join(", ")
            ),
        ));
    }
    let identifies = match map.take("identifies") {
        None => None,
        Some((_, node)) => Some(identifies(node)?),
    };
    let versions = versions(map.require("versions")?)?;
    let source = map.text("source", Need::Required)?.unwrap_or_default();
    let settings = match map.require("settings")? {
        Node::List(rows, _) => rows
            .into_iter()
            .enumerate()
            .map(|(index, node)| row(index, node))
            .collect::<Result<Vec<Row>, Problem>>()?,
        other => {
            return Err(problem(
                other.position(),
                "settings",
                "a list of rows (`- setting: ...`)",
            ));
        }
    };
    map.finish()?;
    // Two rows may not set one thing for the same version.
    for version in &versions.0 {
        let mut set: Vec<&str> = Vec::new();
        for row in settings.iter().filter(|row| row.applies_to(*version)) {
            if set.contains(&row.setting.as_str()) {
                return Err(problem(
                    versions.1,
                    "settings",
                    format!(
                        "two rows set {} for {}",
                        row.setting,
                        version_text(*version)
                    ),
                ));
            }
            set.push(&row.setting);
        }
    }
    Ok(File {
        product: product.0,
        vendor: vendor.map(|(vendor, _)| vendor),
        identifies,
        versions: versions.0,
        source: source.0,
        settings,
    })
}

fn identifies(node: Node) -> Result<Identifies, Problem> {
    let Node::Map(entries, at) = node else {
        return Err(problem(
            node.position(),
            "identifies",
            "a mapping (`vendor_identification: ...`)",
        ));
    };
    let mut map = Fields::new(entries, at, "identifies.");
    let vendor_identification = map
        .line("vendor_identification", Need::Required)?
        .unwrap_or_default()
        .0;
    let server_name = map
        .line("server_name", Need::Optional)?
        .map(|(text, _)| text);
    let product_name = map
        .line("product_name", Need::Optional)?
        .map(|(text, _)| text);
    let (version_from, from_at) = map
        .line("version_from", Need::Required)?
        .unwrap_or_default();
    if !VERSION_FROM.contains(&version_from.as_str()) {
        return Err(problem(
            from_at,
            "identifies.version_from",
            format!("one of {}, not {version_from:?}", VERSION_FROM.join(", ")),
        ));
    }
    map.finish()?;
    Ok(Identifies {
        vendor_identification,
        server_name,
        product_name,
        version_from,
    })
}

fn versions(node: Node) -> Result<(Vec<Version>, Position), Problem> {
    let at = node.position();
    let Node::List(items, _) = node else {
        return Err(problem(
            at,
            "versions",
            "a list of versions (`[\"5.30.0\"]`)",
        ));
    };
    let mut versions = Vec::new();
    for (index, item) in items.into_iter().enumerate() {
        let key = format!("versions[{index}]");
        let Node::Text(text, item_at) = item else {
            return Err(problem(item.position(), &key, "a version is a text"));
        };
        let version = version(&text).ok_or_else(|| {
            problem(
                item_at,
                &key,
                format!("a version is major.minor.patch, like 5.30.0, not {text:?}"),
            )
        })?;
        if versions.contains(&version) {
            return Err(problem(item_at, &key, "the version is listed twice"));
        }
        versions.push(version);
    }
    if versions.is_empty() {
        return Err(problem(
            at,
            "versions",
            "list the versions the profile was prepared for",
        ));
    }
    Ok((versions, at))
}

fn row(index: usize, node: Node) -> Result<Row, Problem> {
    let prefix = format!("settings[{index}].");
    let Node::Map(entries, at) = node else {
        return Err(problem(
            node.position(),
            &format!("settings[{index}]"),
            "a row is a mapping (`setting: ...`, `value: ...`)",
        ));
    };
    let mut map = Fields::new(entries, at, &prefix);
    let (setting, setting_at) = map.line("setting", Need::Required)?.unwrap_or_default();
    let Some((_, values)) = SETTINGS.iter().find(|(name, _)| *name == setting) else {
        let key = format!("{prefix}setting");
        if let Some((_, why)) = NEVER.iter().find(|(name, _)| *name == setting) {
            return Err(problem(
                setting_at,
                &key,
                format!("a profile never sets {setting}: {why}"),
            ));
        }
        let names: Vec<&str> = SETTINGS.iter().map(|(name, _)| *name).collect();
        return Err(problem(
            setting_at,
            &key,
            format!(
                "there is no setting {setting:?}; a profile sets: {}",
                names.join(", ")
            ),
        ));
    };
    let (value, value_at) = map.line("value", Need::Required)?.unwrap_or_default();
    if !values.contains(&value.as_str()) {
        return Err(problem(
            value_at,
            &format!("{prefix}value"),
            format!("{setting} is one of {}, not {value:?}", values.join(", ")),
        ));
    }
    let since = map.version("since", Need::Required)?.unwrap_or_default();
    let until = map.version("until", Need::Optional)?;
    if let Some((until, until_at)) = until
        && until < since.0
    {
        return Err(problem(
            until_at,
            &format!("{prefix}until"),
            "`until` is before `since`",
        ));
    }
    let note = match map.take("note") {
        None => {
            return Err(problem(
                at,
                &format!("{prefix}note"),
                "is required: every setting says why (docs/interop.md)",
            ));
        }
        Some((_, node)) => note(&prefix, node)?,
    };
    map.finish()?;
    Ok(Row {
        setting,
        value,
        since: since.0,
        until: until.map(|(until, _)| until),
        note,
    })
}

fn note(prefix: &str, node: Node) -> Result<Note, Problem> {
    let prefix = format!("{prefix}note.");
    let Node::Map(entries, at) = node else {
        return Err(problem(
            node.position(),
            prefix.trim_end_matches('.'),
            "a mapping of date, change, reason, standard and evidence",
        ));
    };
    let mut map = Fields::new(entries, at, &prefix);
    let (date, date_at) = map.line("date", Need::Required)?.unwrap_or_default();
    if !is_date(&date) {
        return Err(problem(
            date_at,
            &format!("{prefix}date"),
            format!("a date is YYYY-MM-DD, not {date:?}"),
        ));
    }
    let mut text = |key| {
        map.text(key, Need::Required)
            .map(|text| text.unwrap_or_default().0)
    };
    let change = text("change")?;
    let reason = text("reason")?;
    let standard = text("standard")?;
    let evidence = text("evidence")?;
    map.finish()?;
    Ok(Note {
        date,
        change,
        reason,
        standard,
        evidence,
    })
}

/// Whether a key must be there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Need {
    Required,
    Optional,
}

/// The keys of one mapping, taken one by one: what is left at the end is a
/// key the format does not have.
pub(crate) struct Fields {
    pub(crate) entries: Vec<(String, Position, Node)>,
    pub(crate) at: Position,
    pub(crate) prefix: String,
}

impl Fields {
    pub(crate) fn new(
        entries: Vec<(String, Position, Node)>,
        at: Position,
        prefix: &str,
    ) -> Fields {
        Fields {
            entries,
            at,
            prefix: prefix.to_string(),
        }
    }

    fn key(&self, key: &str) -> String {
        format!("{}{key}", self.prefix)
    }

    pub(crate) fn take(&mut self, key: &str) -> Option<(Position, Node)> {
        let index = self.entries.iter().position(|(name, ..)| name == key)?;
        let (_, at, node) = self.entries.remove(index);
        Some((at, node))
    }

    pub(crate) fn require(&mut self, key: &str) -> Result<Node, Problem> {
        self.take(key)
            .map(|(_, node)| node)
            .ok_or_else(|| problem(self.at, &self.key(key), "is required"))
    }

    /// A text, possibly of several lines. An empty value is no value.
    fn text(&mut self, key: &str, need: Need) -> Result<Option<(String, Position)>, Problem> {
        let name = self.key(key);
        let value = match self.take(key) {
            Some((_, Node::Text(text, at))) if !text.trim().is_empty() => Some((text, at)),
            Some((_, Node::Text(..))) | None => None,
            Some((_, other)) => {
                return Err(problem(other.position(), &name, "a text was expected"));
            }
        };
        if let Some((text, at)) = &value
            && let Some(bad) = text
                .chars()
                .find(|c| c.is_control() && *c != '\n' && *c != '\t')
        {
            return Err(problem(
                *at,
                &name,
                format!("the text has a control character ({bad:?})"),
            ));
        }
        if value.is_none() && need == Need::Required {
            return Err(problem(self.at, &name, "is required"));
        }
        Ok(value.map(|(text, at)| (text.trim_end().to_string(), at)))
    }

    /// A text of one line.
    pub(crate) fn line(
        &mut self,
        key: &str,
        need: Need,
    ) -> Result<Option<(String, Position)>, Problem> {
        let value = self.text(key, need)?;
        if let Some((text, at)) = &value
            && (text.contains('\n') || text.contains('\t'))
        {
            return Err(problem(*at, &self.key(key), "a text of one line"));
        }
        Ok(value.map(|(text, at)| (text.trim().to_string(), at)))
    }

    fn version(&mut self, key: &str, need: Need) -> Result<Option<(Version, Position)>, Problem> {
        let Some((text, at)) = self.line(key, need)? else {
            return Ok(None);
        };
        let version = version(&text).ok_or_else(|| {
            problem(
                at,
                &self.key(key),
                format!("a version is major.minor.patch, like 5.30.0, not {text:?}"),
            )
        })?;
        Ok(Some((version, at)))
    }

    /// Fails on a key no one took.
    fn finish(self) -> Result<(), Problem> {
        match self.entries.first() {
            None => Ok(()),
            Some((key, at, _)) => {
                let message = match NEVER.iter().find(|(name, _)| *name == key.as_str()) {
                    // `tls:` or `port:` anywhere: what a profile never sets.
                    Some((_, why)) => format!("a profile never sets {key}: {why}"),
                    None => "the format has no such key (docs/profiles/format.md)".to_string(),
                };
                Err(problem(*at, &format!("{}{key}", self.prefix), &message))
            }
        }
    }
}

/// `major.minor.patch`, each a number.
pub fn version(text: &str) -> Option<Version> {
    let mut parts = text.trim().split('.');
    let mut number = || -> Option<u16> {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let version = [number()?, number()?, number()?];
    parts.next().is_none().then_some(version)
}

/// `major.minor.patch` as text.
pub fn version_text([major, minor, patch]: Version) -> String {
    format!("{major}.{minor}.{patch}")
}

/// `YYYY-MM-DD`, with a month and a day that can be.
fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let digits = |range: std::ops::Range<usize>| {
        text.get(range)
            .filter(|part| part.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|part| part.parse::<u32>().ok())
    };
    matches!(
        (digits(0..4), digits(5..7), digits(8..10)),
        (Some(_), Some(1..=12), Some(1..=31))
    )
}

/// The name a product is known by besides its own: lower case, with `_`
/// for every run of what is not a letter or a digit (`Cosmian KMS` is
/// `cosmian_kms`).
pub fn name_of(product: &str) -> String {
    let mut name = String::new();
    for c in product.chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c.to_ascii_lowercase());
        } else if !name.is_empty() && !name.ends_with('_') {
            name.push('_');
        }
    }
    name.trim_end_matches('_').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VENDORS: &[&str] = &["cosmian"];

    const GOOD: &str = r#"
format: 1
product: Example KMS
vendor: cosmian
identifies:
  vendor_identification: example
  server_name: Example KMS
  version_from: server_version
versions: ["1.2.3", 1.3.0]
source: measured by hand
settings:
  - setting: mask_names
    value: number
    since: 1.2.3
    note:
      date: 2026-12-10
      change: masks as numbers
      reason: |
        the server refuses names
        over JSON
      standard: KMIP Profiles 2.1 §5.5.1.6.4
      evidence: a test
"#;

    fn refused(text: &str) -> Problem {
        parse(text, VENDORS).expect_err("refused")
    }

    #[test]
    fn a_good_file_is_read() {
        let file = parse(GOOD, VENDORS).unwrap();
        assert_eq!(file.product, "Example KMS");
        assert_eq!(file.versions, vec![[1, 2, 3], [1, 3, 0]]);
        assert_eq!(
            file.settings[0].note.reason,
            "the server refuses names\nover JSON"
        );
        assert_eq!(
            file.identifies.unwrap().server_name.as_deref(),
            Some("Example KMS")
        );
    }

    #[test]
    fn what_yaml_has_and_a_profile_does_not_is_refused() {
        let cases = [
            (
                GOOD.replace("source: measured", "source: &a measured"),
                "anchors",
            ),
            (
                GOOD.replace(
                    "versions: [\"1.2.3\", 1.3.0]",
                    "versions: !!seq [\"1.2.3\"]",
                ),
                "tags",
            ),
            (
                GOOD.replace("source: measured by hand", "source: *a"),
                "not YAML",
            ),
            (format!("{GOOD}---\nformat: 1\n"), "one document"),
            (
                GOOD.replace("product: Example KMS", "product: Example KMS\nproduct: x"),
                "twice",
            ),
            (
                GOOD.replace("source:", "colour: red\nsource:"),
                "no such key",
            ),
            (
                GOOD.replace("source:", "port: 5696\nsource:"),
                "never sets port",
            ),
            (GOOD.replace("format: 1", "format: 2"), "format 1"),
            (
                GOOD.replace("value: number", "value: nmber"),
                "one of by_name, number",
            ),
            (
                GOOD.replace("setting: mask_names", "setting: identifier_check"),
                "never sets",
            ),
            (
                GOOD.replace("since: 1.2.3", "since: 1.2"),
                "major.minor.patch",
            ),
            (
                GOOD.replace("date: 2026-12-10", "date: 2026-13-10"),
                "YYYY-MM-DD",
            ),
            (
                GOOD.replace("evidence: a test", "evidence: \"\""),
                "required",
            ),
            (
                GOOD.replace("vendor: cosmian", "vendor: acme"),
                "no vendor tables",
            ),
            (
                GOOD.replace("version_from: server_version", "version_from: build_level"),
                "one of server_version",
            ),
            (
                GOOD.replace("product: Example KMS", "product: \"a\\0b\""),
                "control character",
            ),
            ("[1, [2, [3, [4, [5]]]]]".to_string(), "too deep"),
            (String::new(), "empty"),
            ("a: b".repeat(MAX_BYTES), "at most"),
        ];
        for (text, expected) in cases {
            let problem = refused(&text);
            assert!(
                problem.to_string().contains(expected),
                "{expected:?} not in {problem}"
            );
        }
    }

    #[test]
    fn a_refusal_says_the_line_and_the_key() {
        let problem = refused(&GOOD.replace("value: number", "value: nmber"));
        assert_eq!(problem.line, 13);
        assert_eq!(problem.key, "settings[0].value");
        assert!(
            problem
                .to_string()
                .starts_with("line 13, column 12: settings[0].value: ")
        );
    }

    #[test]
    fn two_rows_may_not_set_one_thing_for_a_version() {
        let row = GOOD.split("  - setting").nth(1).unwrap();
        let text = format!("{GOOD}  - setting{row}");
        assert!(
            refused(&text)
                .to_string()
                .contains("two rows set mask_names")
        );
    }

    #[test]
    fn names_are_lower_case_with_underscores() {
        assert_eq!(name_of("Cosmian KMS"), "cosmian_kms");
        assert_eq!(name_of("  Acme -- HSM 2 "), "acme_hsm_2");
        assert_eq!(version("5.30.0"), Some([5, 30, 0]));
        assert_eq!(version("5.30"), None);
        assert_eq!(version("5.+30.0"), None);
    }
}
