//! Plays the OASIS KMIP test cases against a server and says which pass
//! (`docs/oasis-player.md`).
//!
//! A case is a file of `tests/vectors/oasis`: requests, each followed by
//! the response a conformant server gives. [`play`] sends each request and
//! compares what comes back with the case, as KMIP Profiles 2.1 §4.1
//! (*Permitted Test Case Variations*) says. [`replay`] is the other side: it
//! answers a client exactly what the case says, which is how the tests show
//! that `play` passes a perfect server.
//!
//! Messages are raw trees ([`Ttlv`]), not the typed requests and responses
//! of `kmipkit::protocol`: a case may send what the typed model would not
//! write, and a server may answer what it would not read.

mod compare;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::codec::xml;
use kmipkit::spec::{Enumeration, ItemType, Operation, Tag};
use kmipkit::transport::{Responder, Transport};
use kmipkit::ttlv::{self, Ttlv, Value};

use compare::Sender;

/// One test case: the requests of a file, each with its expected response, or
/// with each of those that are right.
#[derive(Debug)]
pub struct Case {
    /// The name of the file without its extension: `BL-M-1-21`.
    pub name: String,
    steps: Vec<(Message, Vec<Message>)>,
}

impl Case {
    /// Reads the case in a file.
    pub fn load(path: &Path) -> Result<Case, String> {
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
        Case::parse(&name, &text)
    }

    /// Reads a case from the text of its file.
    pub fn parse(name: &str, text: &str) -> Result<Case, String> {
        let document = roxmltree::Document::parse(text).map_err(|error| error.to_string())?;
        let mut messages = document
            .root_element()
            .children()
            .filter(|node| node.is_element())
            .peekable();
        let mut steps = Vec::new();
        while let Some(request) = messages.next() {
            let number = steps.len() + 1;
            let is = |node: roxmltree::Node<'_, '_>, tag: Tag| node.has_tag_name(tag.wire_name());
            if !is(request, Tag::RequestMessage) {
                let found = request.tag_name().name();
                return Err(format!(
                    "step {number} starts with a {found}, not a request"
                ));
            }
            let message = |node, side: &str| {
                Message::parse(text, node)
                    .map_err(|error| format!("step {number}, {side}: {error}"))
            };
            let request = message(request, "request")?;
            let mut responses = Vec::new();
            while let Some(node) = messages.next_if(|node| is(*node, Tag::ResponseMessage)) {
                responses.push(message(node, "response")?);
            }
            if responses.is_empty() {
                return Err(format!("the request of step {number} has no response"));
            }
            steps.push((request, responses));
        }
        Ok(Case {
            name: name.to_string(),
            steps,
        })
    }

    /// The version of KMIP of its requests, `2.1`, if its first one says it.
    pub fn version(&self) -> Option<String> {
        let (request, _) = self.steps.first()?;
        let header = request.tree.child(Tag::RequestHeader)?;
        let version = header.child(Tag::ProtocolVersion)?;
        let number = |tag| match version.child(tag)?.value {
            Value::Integer(number) => Some(number),
            _ => None,
        };
        let major = number(Tag::ProtocolVersionMajor)?;
        Some(format!("{major}.{}", number(Tag::ProtocolVersionMinor)?))
    }

    /// How many requests the case sends.
    pub fn steps(&self) -> usize {
        self.steps.len()
    }
}

/// The cases (`*.txt`, `*.xml`) of a folder and of the folders in it, sorted.
pub fn case_files(folder: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            files.extend(case_files(&path)?);
        } else if path.extension().is_some_and(|e| e == "txt" || e == "xml") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// One message of a case: its tree, and where its symbols are.
#[derive(Debug)]
struct Message {
    /// The message, with a value of no meaning where the case has a symbol.
    tree: Ttlv,
    /// The symbols (`$UNIQUE_IDENTIFIER_0`, `$NOW-3600`), by the position of
    /// their item: the index of each item among its siblings, from the top.
    symbols: BTreeMap<Vec<usize>, String>,
}

impl Message {
    fn parse(text: &str, node: roxmltree::Node<'_, '_>) -> Result<Message, String> {
        let start = node.range().start;
        let mut xml = text[node.range()].to_string();
        let mut symbols = BTreeMap::new();
        let mut found = Vec::new();
        symbols_in(node, &mut Vec::new(), &mut found);
        // From the last to the first: the earlier places in the text stay true.
        for (position, element, value) in found.into_iter().rev() {
            let symbol = value.value();
            let item_type = element.attribute("type").and_then(|name| {
                let entry = ItemType::ENTRIES.iter().find(|e| e.wire_name == name)?;
                Some(entry.item)
            });
            // What the decoder reads where the type cannot hold the symbol.
            let stand_in = match (item_type, now_offset(symbol).is_some()) {
                (Some(ItemType::DateTime), true) => "0x0000000000000000",
                (Some(ItemType::DateTimeExtended), true) => "0",
                (Some(ItemType::ByteString), false) => "",
                (
                    Some(
                        ItemType::TextString
                        | ItemType::Identifier
                        | ItemType::Reference
                        | ItemType::NameReference,
                    ),
                    false,
                ) => symbol,
                _ => return Err(format!("the symbol {symbol} is where none can be read")),
            };
            let place = value.range_value();
            xml.replace_range(place.start - start..place.end - start, stand_in);
            symbols.insert(position, symbol.to_string());
        }
        let tree = xml::decode(&xml).map_err(|error| error.to_string())?;
        // The decoder gives an item for each element, in the same order.
        for position in symbols.keys() {
            let mut item = &tree;
            for &index in position {
                item = item
                    .children()
                    .get(index)
                    .ok_or("an element was not read")?;
            }
        }
        Ok(Message { tree, symbols })
    }

    /// The message with a value in place of each symbol: what `known` has
    /// for it, or a new one, which `known` keeps.
    fn fill(&self, known: &mut Symbols) -> Ttlv {
        let mut tree = self.tree.clone();
        for (position, symbol) in &self.symbols {
            let mut item = &mut tree;
            for &index in position {
                let Value::Structure(children) = &mut item.value else {
                    unreachable!("`parse` found the item of every symbol");
                };
                item = &mut children[index];
            }
            item.value = known.value(symbol, &item.value);
        }
        tree
    }
}

/// Every element of `node` and below whose value is a symbol, with its
/// position and that value.
fn symbols_in<'a, 'input>(
    node: roxmltree::Node<'a, 'input>,
    position: &mut Vec<usize>,
    found: &mut Vec<(
        Vec<usize>,
        roxmltree::Node<'a, 'input>,
        roxmltree::Attribute<'a, 'input>,
    )>,
) {
    if let Some(value) = node.attribute_node("value")
        && value.value().starts_with('$')
    {
        found.push((position.clone(), node, value));
    }
    for (index, child) in node.children().filter(|c| c.is_element()).enumerate() {
        position.push(index);
        symbols_in(child, position, found);
        position.pop();
    }
}

/// The seconds a symbol of time adds to now: 0 for `$NOW`, -3600 for
/// `$NOW-3600`. `None` for any other symbol.
fn now_offset(symbol: &str) -> Option<i64> {
    match symbol.strip_prefix("$NOW")? {
        "" => Some(0),
        offset => offset.parse().ok(),
    }
}

/// What the symbols of a case stand for in one run of it.
#[derive(Debug, Clone)]
struct Symbols {
    /// `$NOW`, in seconds since 1970.
    now: i64,
    /// The text or the bytes of each symbol that is not a time.
    values: HashMap<String, Vec<u8>>,
    /// The symbols of time a request carried, with the second each was.
    dates: HashMap<String, i64>,
    /// The identifiers of the objects the server generated: their keys are
    /// its own, and so is what is made with them (`compare::generated`).
    generated: HashSet<Vec<u8>>,
    /// The identifiers of the keys whose parameters draw a random number each
    /// time they encrypt or sign, with that operation (`compare::draws`).
    drawing: HashSet<(Operation, Vec<u8>)>,
}

impl Symbols {
    fn new() -> Symbols {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        Symbols {
            now: now.map_or(0, |now| now.as_secs() as i64),
            values: HashMap::new(),
            dates: HashMap::new(),
            generated: HashSet::new(),
            drawing: HashSet::new(),
        }
    }

    /// The value to write for `symbol` in an item that now holds `slot`.
    /// A symbol nothing has given a value yet gets one made here, as the
    /// Profiles say (§4: "a reasonable appearing datum of the expected
    /// type").
    fn value(&mut self, symbol: &str, slot: &Value) -> Value {
        if let Some(offset) = now_offset(symbol) {
            let seconds = *self
                .dates
                .entry(symbol.to_string())
                .or_insert(self.now + offset);
            return match slot {
                Value::DateTimeExtended(_) => Value::DateTimeExtended(seconds * 1_000_000),
                _ => Value::DateTime(seconds),
            };
        }
        let content = self.values.entry(symbol.to_string()).or_insert_with(|| {
            // Different in every run: `RandomState` starts from random keys.
            let unique = std::hash::RandomState::new().build_hasher().finish();
            match slot {
                Value::ByteString(_) => [unique.to_be_bytes(), (!unique).to_be_bytes()].concat(),
                _ => format!("{}-{unique:016x}", symbol[1..].to_lowercase()).into_bytes(),
            }
        });
        retyped(slot, content)
    }
}

/// `content` as a value of the type of `slot`: a string or bytes, the two
/// kinds of item a symbol that is not a time is read in ([`Message::parse`]).
fn retyped(slot: &Value, content: &[u8]) -> Value {
    let text = || String::from_utf8_lossy(content).into_owned();
    match slot {
        Value::ByteString(_) => Value::ByteString(content.to_vec()),
        Value::Identifier(_) => Value::Identifier(text()),
        Value::Reference(_) => Value::Reference(text()),
        Value::NameReference(_) => Value::NameReference(text()),
        _ => Value::TextString(text()),
    }
}

/// Plays a case on a connection to a server: sends each request and compares
/// its response with the case's. `Err` says the first difference: the step
/// (from 1), the item, and what was expected and what came.
///
/// The requests after a difference are still sent: the last ones of a case
/// destroy what it created, and what is left on the server would be found
/// by the next case. The connection is the caller's: one for each case.
pub fn play(case: &Case, server: &mut dyn Transport) -> Result<(), String> {
    play_with(case, server, |_, answer| answer)
}

/// As [`play`], whatever a server does with the *Client Correlation Value* and
/// the *Server Correlation Value* in the header of its responses: one the case
/// does not have, or one it has and the server does not give. They are for the
/// logs of the two sides, and a difference there would hide what the rest of
/// the case says of the server.
pub fn play_with_any_correlation(case: &Case, server: &mut dyn Transport) -> Result<(), String> {
    play_with(case, server, correlated_as)
}

/// The answer with the correlation values of the case in its header.
fn correlated_as(expected: &Ttlv, mut answer: Ttlv) -> Ttlv {
    const VALUES: [Tag; 2] = [Tag::ClientCorrelationValue, Tag::ServerCorrelationValue];
    let is_one = |item: &Ttlv| VALUES.iter().any(|tag| item.tag == *tag);
    let header = |message: &Ttlv| message.child(Tag::ResponseHeader).cloned();
    let (Some(wanted), Value::Structure(items)) = (header(expected), &mut answer.value) else {
        return answer;
    };
    for item in items.iter_mut().filter(|i| i.tag == Tag::ResponseHeader) {
        let Value::Structure(fields) = &mut item.value else {
            continue;
        };
        fields.retain(|field| !is_one(field));
        let place = fields.iter().position(|f| f.tag == Tag::BatchCount);
        let place = place.unwrap_or(fields.len());
        let those = wanted.children().iter().filter(|field| is_one(field));
        fields.splice(place..place, those.cloned());
    }
    answer
}

/// Plays a case; `seen` gives the answer that is compared, from the case's and
/// the server's.
fn play_with(
    case: &Case,
    server: &mut dyn Transport,
    seen: impl Fn(&Ttlv, Ttlv) -> Ttlv,
) -> Result<(), String> {
    let mut known = Symbols::new();
    let mut first = None;
    for (number, (request, responses)) in case.steps.iter().enumerate() {
        let step = |error: String| format!("step {}: {error}", number + 1);
        let sent = request.fill(&mut known);
        let bytes = ttlv::encode(&sent).map_err(|error| step(error.to_string()))?;
        let answer = match server.exchange(&bytes) {
            Ok(answer) => answer,
            // Nothing more can be sent on it.
            Err(error) => return Err(first.unwrap_or_else(|| step(error.to_string()))),
        };
        let difference = match ttlv::decode(&answer) {
            Ok(answer) => {
                let compare = |response: &Message| {
                    let mut learnt = known.clone();
                    let seen = seen(&response.tree, answer.clone());
                    let from = Sender::Server(&sent);
                    let result = compare::message(response, &seen, &case.name, &mut learnt, from);
                    (result, learnt)
                };
                let (mut result, mut learnt) = compare(&responses[0]);
                // The first is the one a difference is told of.
                for other in &responses[1..] {
                    if result.is_err() {
                        let (is_it, of_it) = compare(other);
                        if is_it.is_ok() {
                            (result, learnt) = (is_it, of_it);
                        }
                    }
                }
                known = learnt;
                match responses.len() {
                    1 => result,
                    right => result.map_err(|e| format!("{e} (none of the {right} right answers)")),
                }
            }
            Err(error) => Err(error.to_string()),
        };
        if let (None, Err(difference)) = (&first, difference) {
            first = Some(step(difference));
        }
    }
    first.map_or(Ok(()), Err)
}

/// The replay double: answers a client what the case says, request by
/// request, with a value of its own for each symbol the case leaves to the
/// server. `Err` says the first request that was not the case's (it is
/// answered all the same), or that the client left early.
pub fn replay(case: &Case, client: &mut dyn Responder) -> Result<(), String> {
    let mut known = Symbols::new();
    let mut first = None;
    for (number, (request, responses)) in case.steps.iter().enumerate() {
        let step = |error: String| format!("step {}: {error}", number + 1);
        let received = client.receive().map_err(|error| step(error.to_string()))?;
        let received = received.ok_or_else(|| step("the client closed the connection".into()))?;
        let received = ttlv::decode(&received).map_err(|error| step(error.to_string()))?;
        let difference =
            compare::message(request, &received, &case.name, &mut known, Sender::Client);
        let answer = ttlv::encode(&responses[0].fill(&mut known));
        let answer = answer.map_err(|error| step(error.to_string()))?;
        client
            .reply(&answer)
            .map_err(|error| step(error.to_string()))?;
        if let (None, Err(difference)) = (&first, difference) {
            first = Some(step(difference));
        }
    }
    first.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_correlation_values_of_the_case_and_nothing_else_of_its_header() {
        let text = |tag: Tag, text: &str| Ttlv::new(tag, Value::TextString(text.into()));
        let response = |mut fields: Vec<Ttlv>, count| {
            fields.push(Ttlv::new(Tag::BatchCount, Value::Integer(count)));
            let header = Ttlv::structure(Tag::ResponseHeader, fields);
            Ttlv::structure(Tag::ResponseMessage, vec![header])
        };
        let (client, server) = (Tag::ClientCorrelationValue, Tag::ServerCorrelationValue);
        let case = response(vec![text(server, "of the case")], 1);
        let answer = || response(vec![text(client, "echoed")], 2);
        let seen = correlated_as(&case, answer());
        assert_eq!(seen, response(vec![text(server, "of the case")], 2));
        // And of a case that has none.
        let seen = correlated_as(&response(vec![], 1), answer());
        assert_eq!(seen, response(vec![], 2));
    }
}
