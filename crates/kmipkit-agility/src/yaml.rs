//! The YAML of a policy file, read strictly: a stream of events
//! (`saphyr-parser`) made into a tree whose every scalar is text. Anchors,
//! aliases, tags, a key given twice, a second document, a file larger than
//! [`MAX_BYTES`], a nesting deeper than [`MAX_DEPTH`] and a list or mapping
//! longer than [`MAX_ITEMS`] are refused before the policy is looked at. A
//! policy may come from a server: nothing in it is trusted. The same rules
//! as the reader of profiles (`docs/profiles/format.md`), with room for a
//! policy's rules.

use std::fmt;

use saphyr_parser::{Event, Parser, ScanError, Span};

use crate::names::one_line;

/// The largest file read, in bytes.
pub const MAX_BYTES: usize = 256 * 1024;

/// The deepest nesting of mappings and lists: the document, `recipes`, a
/// recipe, its `attributes`, a list of mask bits.
pub const MAX_DEPTH: usize = 5;

/// The most items of one list or mapping.
pub const MAX_ITEMS: usize = 1024;

/// Why a policy was refused: where, and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Problem {
    /// The line, from 1; 0 when the problem is the whole policy.
    pub line: usize,
    /// The column, from 1; 0 with no line.
    pub column: usize,
    /// The key the problem is in (`rules[2].allow`), or empty.
    pub key: String,
    /// What is wrong.
    pub message: String,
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

impl std::error::Error for Problem {}

/// Where something is in the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Position {
    line: usize,
    column: usize,
}

impl Position {
    fn of(span: Span) -> Position {
        Position {
            line: span.start.line(),
            column: span.start.col() + 1,
        }
    }
}

/// A problem at `at`, in `key`: both on one line, since they may have a key of
/// the text.
pub fn problem(at: Position, key: &str, message: impl Into<String>) -> Problem {
    let message: String = message.into();
    Problem {
        line: at.line,
        column: at.column,
        key: one_line(key),
        message: one_line(&message),
    }
}

/// A value of the document: every scalar is text.
#[derive(Debug)]
pub enum Node {
    /// A scalar.
    Text(String, Position),
    /// A list.
    List(Vec<Node>, Position),
    /// A mapping, its keys in the order written.
    Map(Vec<(String, Position, Node)>, Position),
}

impl Node {
    /// Where the value starts.
    pub fn position(&self) -> Position {
        match self {
            Node::Text(_, at) | Node::List(_, at) | Node::Map(_, at) => *at,
        }
    }
}

/// The events of the text, with the checks that do not depend on the
/// format: what YAML has and a policy never needs.
struct Events<'a> {
    parser: Parser<'a, saphyr_parser::StrInput<'a>>,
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
        message: one_line(&format!("not YAML: {}", error.info())),
    }
}

/// Reads one value, whose first event is `first`, nested at `depth`.
fn node<'a>(
    events: &mut Events<'a>,
    first: (Event<'a>, Position),
    depth: usize,
) -> Result<Node, Problem> {
    let (event, at) = first;
    let too_deep = || problem(at, "", "nested too deep for a policy");
    let too_long = |at| problem(at, "", format!("at most {MAX_ITEMS} items"));
    match event {
        Event::Scalar(text, ..) => Ok(Node::Text(text.into_owned(), at)),
        Event::SequenceStart(..) => {
            if depth >= MAX_DEPTH {
                return Err(too_deep());
            }
            let mut items = Vec::new();
            loop {
                let next = events.next()?;
                if matches!(next.0, Event::SequenceEnd) {
                    return Ok(Node::List(items, at));
                }
                if items.len() >= MAX_ITEMS {
                    return Err(too_long(next.1));
                }
                items.push(node(events, next, depth + 1)?);
            }
        }
        Event::MappingStart(..) => {
            if depth >= MAX_DEPTH {
                return Err(too_deep());
            }
            let mut entries: Vec<(String, Position, Node)> = Vec::new();
            loop {
                let (key, key_at) = events.next()?;
                let key = match key {
                    Event::MappingEnd => return Ok(Node::Map(entries, at)),
                    Event::Scalar(key, ..) => key.into_owned(),
                    _ => return Err(problem(key_at, "", "a key is a text")),
                };
                if entries.iter().any(|(known, ..)| *known == key) {
                    return Err(problem(key_at, &key, "the key is given twice"));
                }
                if entries.len() >= MAX_ITEMS {
                    return Err(too_long(key_at));
                }
                let value = events.next()?;
                let value = node(events, value, depth + 1)?;
                entries.push((key, key_at, value));
            }
        }
        _ => Err(problem(at, "", "a value was expected here")),
    }
}

/// Fails if a text of `bytes` bytes is over [`MAX_BYTES`].
pub fn check_size(bytes: usize) -> Result<(), Problem> {
    if bytes > MAX_BYTES {
        return Err(problem(
            Position::default(),
            "",
            format!("the policy has {bytes} bytes; at most {MAX_BYTES}"),
        ));
    }
    Ok(())
}

/// The one document of `text`.
pub fn document(text: &str) -> Result<Node, Problem> {
    check_size(text.len())?;
    let mut events = Events {
        parser: Parser::new_from_str(text),
    };
    let mut root = None;
    loop {
        let (event, at) = events.next()?;
        match event {
            Event::StreamStart | Event::DocumentEnd | Event::Nothing => {}
            Event::StreamEnd => break,
            Event::DocumentStart(_) => {
                if root.is_some() {
                    return Err(problem(at, "", "a policy file holds one document"));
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
    root.ok_or_else(|| problem(Position::default(), "", "the policy is empty"))
}
