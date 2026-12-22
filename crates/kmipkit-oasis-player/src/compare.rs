//! Whether a message is the one a case has, with the variations KMIP
//! Profiles 2.1 §4.1 permits and no other. The rules are the constants and
//! the short functions at the top; `docs/oasis-player.md` has them as a
//! table, with the sentence of the Profiles behind each.

use kmipkit::spec::{Enumeration, Operation, Tag};
use kmipkit::ttlv::{TagId, Ttlv, Value};

use crate::{Message, Symbols, now_offset, retyped};

/// Items whose content is the server's to choose: only their presence and
/// their type are compared (§4.1.1: Time Stamp, Server Correlation Value,
/// Result Message, Message Extensions, Server Information, Random Number
/// Generator).
const ANY_CONTENT: [Tag; 6] = [
    Tag::TimeStamp,
    Tag::ServerCorrelationValue,
    Tag::ResultMessage,
    Tag::MessageExtension,
    Tag::ServerInformation,
    Tag::RandomNumberGenerator,
];

/// Items a response may have where the case has none (§4.1.1: Result
/// Message and Message Extensions "may or may not be included", and Located
/// Items "may be present").
const MAY_BE_ADDED: [Tag; 3] = [Tag::ResultMessage, Tag::MessageExtension, Tag::LocatedItems];

/// Items a response may lack where the case has one: the first two above.
const MAY_BE_MISSING: [Tag; 2] = [Tag::ResultMessage, Tag::MessageExtension];

/// Who sent the message that is compared.
#[derive(Clone, Copy)]
pub(crate) enum Sender {
    /// A server: the message is a response, for [`crate::play`].
    Server,
    /// A client: the message is a request, for [`crate::replay`], and
    /// every symbol the double knows must come back as it gave it.
    Client,
}

/// A difference: the items from the one compared down to where it is, and
/// what it is.
type Difference = (String, String);

/// Compares `actual` with the message of a case. `Err` is the first
/// difference: `ResponseMessage/BatchItem/ResultStatus: expected ..., got
/// ...`. What `actual` has where the case has a symbol is kept in `known`.
pub(crate) fn message(
    expected: &Message,
    actual: &Ttlv,
    case: &str,
    known: &mut Symbols,
    from: Sender,
) -> Result<(), String> {
    let comparison = Comparison {
        expected,
        case,
        from,
    };
    let top = name(expected.tree.tag);
    if actual.tag != expected.tree.tag {
        return Err(format!("expected a {top}, got a {}", name(actual.tag)));
    }
    comparison
        .item(&expected.tree, actual, &mut Vec::new(), known, None)
        .map_err(|(below, what)| format!("{}: {what}", under(&top, &below)))
}

struct Comparison<'a> {
    expected: &'a Message,
    /// The name of the case, which the names of its objects carry.
    case: &'a str,
    from: Sender,
}

impl Comparison<'_> {
    /// Compares two items of the same tag. `position` is where `expected`
    /// is in its message, and `operation` that of the batch item both are in.
    fn item(
        &self,
        expected: &Ttlv,
        actual: &Ttlv,
        position: &mut Vec<usize>,
        known: &mut Symbols,
        operation: Option<u32>,
    ) -> Result<(), Difference> {
        let differs = |what: String| Err((String::new(), what));
        let (wanted, found) = (expected.value.item_type(), actual.value.item_type());
        if wanted != found {
            return differs(format!(
                "expected a {}, got a {}",
                wanted.name(),
                found.name()
            ));
        }
        if let Some(symbol) = self.expected.symbols.get(position.as_slice()) {
            return self.symbol(symbol, actual, known).or_else(differs);
        }
        let is = |tags: &[Tag]| tags.iter().any(|tag| expected.tag == *tag);
        // Vendor Identification is the server's in the answer to Query, and
        // the client's in an attribute of a vendor.
        let in_query = operation == Some(Operation::Query.value());
        if is(&ANY_CONTENT) || (in_query && is(&[Tag::VendorIdentification])) {
            return Ok(());
        }
        match (&expected.value, &actual.value) {
            (Value::Structure(_), _) => self.children(expected, actual, position, known, operation),
            // TTLV pads a big integer to eight bytes; XML need not.
            (Value::BigInteger(wanted), Value::BigInteger(found))
                if trimmed(wanted) == trimmed(found) =>
            {
                Ok(())
            }
            // §4.1.1: a text with the test identifier may get "additional
            // vendor or application prefixes".
            (Value::TextString(wanted), Value::TextString(found))
                if wanted.contains(self.case) && found.ends_with(wanted.as_str()) =>
            {
                Ok(())
            }
            (wanted, found) if wanted == found => Ok(()),
            _ => differs(format!(
                "expected {}, got {}",
                shown(expected),
                shown(actual)
            )),
        }
    }

    /// Compares `actual` with what the symbol stands for, or learns it.
    fn symbol(&self, symbol: &str, actual: &Ttlv, known: &mut Symbols) -> Result<(), String> {
        if let Some(offset) = now_offset(symbol) {
            let seconds = match actual.value {
                Value::DateTimeExtended(microseconds) => microseconds.div_euclid(1_000_000),
                Value::DateTime(seconds) => seconds,
                _ => unreachable!("a symbol of time is read in a date ([`Message::parse`])"),
            };
            match self.from {
                Sender::Client => {
                    known.dates.insert(symbol.to_string(), seconds);
                }
                // A date the request gave must come back as it was (§4.1.1
                // lets dates vary "where the value is not specified in the
                // request"). `$NOW` alone is also what the server writes
                // when it sets a date itself, so it says nothing.
                Sender::Server => {
                    if let Some(&sent) = known.dates.get(symbol).filter(|_| offset != 0)
                        && sent != seconds
                    {
                        let sent = Ttlv::new(actual.tag, Value::DateTime(sent));
                        return Err(format!(
                            "expected {symbol}, which the request gave as {}, got {}",
                            shown(&sent),
                            shown(actual)
                        ));
                    }
                }
            }
            return Ok(());
        }
        let content = match &actual.value {
            Value::ByteString(bytes) => bytes.as_slice(),
            Value::TextString(text)
            | Value::Identifier(text)
            | Value::Reference(text)
            | Value::NameReference(text) => text.as_bytes(),
            _ => unreachable!("a symbol is read in a string or in bytes ([`Message::parse`])"),
        };
        // An identifier names one object for the whole case. The other
        // symbols are what an operation gives (a ciphertext, a ticket, a
        // correlation value), and the cases use one name for several: the
        // last a server gave is the one the next request carries.
        let fixed = matches!(self.from, Sender::Client) || symbol.contains("UNIQUE_IDENTIFIER");
        match known.values.get(symbol) {
            Some(before) if fixed && before != content => {
                let before = Ttlv::new(actual.tag, retyped(&actual.value, before));
                Err(format!(
                    "expected {symbol}, which was {}, got {}",
                    shown(&before),
                    shown(actual)
                ))
            }
            _ => {
                known.values.insert(symbol.to_string(), content.to_vec());
                Ok(())
            }
        }
    }

    /// Compares the items of two structures. Each expected item takes the
    /// first actual item of its tag, in order.
    fn children(
        &self,
        expected: &Ttlv,
        actual: &Ttlv,
        position: &mut Vec<usize>,
        known: &mut Symbols,
        operation: Option<u32>,
    ) -> Result<(), Difference> {
        let operation = match expected.child(Tag::Operation).map(|item| &item.value) {
            Some(Value::Enumeration(operation)) if expected.tag == Tag::BatchItem => {
                Some(*operation)
            }
            _ => operation,
        };
        let (others, any_order) = self.latitude(expected.tag, operation);
        let (wanted, found) = (expected.children(), actual.children());
        let mut taken = vec![false; found.len()];
        let mut next = 0;
        for (index, want) in wanted.iter().enumerate() {
            let mut matched = None;
            // The difference with the first item of the tag, and what stands
            // where the item should be.
            let (mut first, mut instead) = (None, None);
            position.push(index);
            for at in if any_order { 0 } else { next }..found.len() {
                let have = &found[at];
                if taken[at] {
                    continue;
                }
                if have.tag == want.tag {
                    let mut learned = known.clone();
                    match self.item(want, have, position, &mut learned, operation) {
                        Ok(()) => {
                            *known = learned;
                            matched = Some(at);
                            break;
                        }
                        Err(difference) => first = first.or(Some(difference)),
                    }
                    if !others {
                        break;
                    }
                } else if !(others || any_order || MAY_BE_ADDED.iter().any(|t| have.tag == *t)) {
                    instead = Some(have.tag);
                    break;
                }
            }
            position.pop();
            if let Some(at) = matched {
                taken[at] = true;
                next = if any_order { 0 } else { at + 1 };
                continue;
            }
            if MAY_BE_MISSING.iter().any(|tag| want.tag == *tag) {
                continue;
            }
            // Which of several items of the same tag, from 1.
            let same = |item: &&Ttlv| item.tag == want.tag;
            let mut label = name(want.tag);
            if wanted.iter().filter(same).count() > 1 {
                label += &format!("[{}]", wanted[..=index].iter().filter(same).count());
            }
            return Err(match (first, instead) {
                (Some((below, mut what)), _) => {
                    if want.tag == Tag::ResultStatus {
                        for tag in [Tag::ResultReason, Tag::ResultMessage] {
                            if let Some(why) = actual.child(tag) {
                                what += &format!(", {why:?}");
                            }
                        }
                    }
                    (under(&label, &below), what)
                }
                (None, Some(instead)) => (label, format!("missing, {} is there", name(instead))),
                (None, None) => (label, "missing".to_string()),
            });
        }
        let added = |at: &usize| !taken[*at] && !MAY_BE_ADDED.iter().any(|t| found[*at].tag == *t);
        match (0..found.len()).find(added).filter(|_| !others) {
            Some(at) => Err((name(found[at].tag), "not in the case".to_string())),
            None => Ok(()),
        }
    }

    /// What the items of a structure may do: whether there may be others
    /// than the case's, and whether they may come in any order.
    fn latitude(&self, tag: TagId, operation: Option<u32>) -> (bool, bool) {
        // §4.1.1, "additional attributes beyond those noted in the
        // response", and §4.1.2, "any permutation of the order".
        if tag == Tag::Attributes {
            return (true, true);
        }
        // §4.1.1: a server reports its own object types and operations in
        // Query, has attributes of its own, and may support more versions.
        // shortcut: more versions are permitted only "if the request has
        // not specified a list", and no case specifies one; look at the
        // request when one does.
        let others = [
            Operation::Query,
            Operation::GetAttributeList,
            Operation::DiscoverVersions,
        ];
        let others =
            tag == Tag::ResponsePayload && others.iter().any(|of| operation == Some(of.value()));
        (others, false)
    }
}

/// The name of a tag in a difference: the one the XML of the cases has.
fn name(tag: TagId) -> String {
    match tag.known() {
        Some(tag) => tag.wire_name().to_string(),
        None => tag.to_string(),
    }
}

/// `label/below`, or `label` alone at the item of the difference.
fn under(label: &str, below: &str) -> String {
    if below.is_empty() {
        label.to_string()
    } else {
        format!("{label}/{below}")
    }
}

/// The value of an item as the library shows it: `Enumeration(Success)`.
fn shown(item: &Ttlv) -> String {
    let whole = format!("{item:?}");
    match whole.split_once(": ") {
        Some((_, value)) => value.to_string(),
        None => whole,
    }
}

/// A big integer without the bytes that only repeat its sign.
fn trimmed(mut bytes: &[u8]) -> &[u8] {
    while let [sign @ (0x00 | 0xFF), next, ..] = bytes
        && (sign & 0x80) == (next & 0x80)
    {
        bytes = &bytes[1..];
    }
    bytes
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use kmipkit::spec::Tag;
    use kmipkit::ttlv::{Ttlv, Value};

    use super::{ANY_CONTENT, MAY_BE_MISSING, Sender, message, trimmed};
    use crate::{Case, Symbols, case_files, now_offset};

    const CASES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vectors/oasis");

    /// The item at a position.
    fn at<'a>(tree: &'a mut Ttlv, position: &[usize]) -> &'a mut Ttlv {
        position.iter().fold(tree, |item, &index| {
            let Value::Structure(children) = &mut item.value else {
                panic!("an item below one that is not a structure");
            };
            &mut children[index]
        })
    }

    /// The position of every item below the top, each before those in it.
    fn positions(item: &Ttlv, position: &mut Vec<usize>, all: &mut Vec<Vec<usize>>) {
        for (index, child) in item.children().iter().enumerate() {
            position.push(index);
            all.push(position.clone());
            positions(child, position, all);
            position.pop();
        }
    }

    /// Another value of the same type. `false` for a structure.
    fn change(value: &mut Value) -> bool {
        match value {
            Value::Structure(_) => return false,
            Value::Integer(v) => *v ^= 1,
            Value::LongInteger(v) | Value::DateTime(v) => *v ^= 1,
            Value::DateTimeExtended(v) => *v ^= 1_000_000,
            Value::Enumeration(v) | Value::Interval(v) => *v ^= 1,
            Value::Boolean(v) => *v = !*v,
            Value::BigInteger(bytes) | Value::ByteString(bytes) => bytes.push(0x5A),
            Value::TextString(text)
            | Value::Identifier(text)
            | Value::Reference(text)
            | Value::NameReference(text) => text.push('~'),
            _ => panic!("a type this test does not know"),
        }
        true
    }

    /// The response to the request `step` (from 1) of a case, as the double
    /// gives it, and what says whether a response is that one.
    fn step(name: &str, step: usize) -> (Ttlv, impl Fn(&Ttlv) -> Result<(), String>) {
        let files = case_files(Path::new(CASES)).unwrap();
        let file = files.iter().find(|file| file.file_stem().unwrap() == name);
        let case = Case::load(file.unwrap()).unwrap();
        let mut known = Symbols::new();
        let mut answer = None;
        for (request, response) in &case.steps[..step] {
            request.fill(&mut known);
            answer = Some(response.fill(&mut known));
        }
        (answer.unwrap(), move |answer: &Ttlv| {
            let expected = &case.steps[step - 1].1;
            message(
                expected,
                answer,
                &case.name,
                &mut known.clone(),
                Sender::Server,
            )
        })
    }

    /// The items of the first item with each of `tags` in turn.
    fn items<'a>(tree: &'a mut Ttlv, tags: &[Tag]) -> &'a mut Vec<Ttlv> {
        let item = tags.iter().fold(tree, |item, tag| {
            let Value::Structure(children) = &mut item.value else {
                panic!("{tag:?} is not in a structure");
            };
            children.iter_mut().find(|child| child.tag == *tag).unwrap()
        });
        match &mut item.value {
            Value::Structure(children) => children,
            _ => panic!("not a structure"),
        }
    }

    #[test]
    fn the_variations_the_profiles_permit_pass() {
        const PAYLOAD: [Tag; 2] = [Tag::BatchItem, Tag::ResponsePayload];

        // Get Attributes: the attributes in another order, with one more,
        // and a message with the result.
        let (mut answer, compare) = step("SKLC-M-3-21", 2);
        let attributes = items(&mut answer, &[PAYLOAD[0], PAYLOAD[1], Tag::Attributes]);
        assert!(attributes.len() > 2);
        attributes.reverse();
        attributes.push(Ttlv::new(Tag::Sensitive, Value::Boolean(false)));
        let result = Ttlv::new(Tag::ResultMessage, Value::TextString("done".into()));
        items(&mut answer, &[Tag::BatchItem]).insert(2, result);
        assert_eq!(compare(&answer), Ok(()));

        // Locate: how many there are.
        let (mut answer, compare) = step("BL-M-1-21", 3);
        items(&mut answer, &PAYLOAD).insert(0, Ttlv::new(Tag::LocatedItems, Value::Integer(1)));
        assert_eq!(compare(&answer), Ok(()));

        // A name with the test identifier: a prefix of the server's.
        let (mut answer, compare) = step("SKLC-O-1-21", 4);
        let name = items(
            &mut answer,
            &[PAYLOAD[0], PAYLOAD[1], Tag::Attributes, Tag::Name],
        );
        name[0].value = Value::TextString("tenant7/SKLC-O-1-21".into());
        assert_eq!(compare(&answer), Ok(()));
        let name = items(
            &mut answer,
            &[PAYLOAD[0], PAYLOAD[1], Tag::Attributes, Tag::Name],
        );
        name[0].value = Value::TextString("another".into());
        assert!(compare(&answer).unwrap_err().ends_with(
            "Attributes/Name/NameValue: expected TextString(\"SKLC-O-1-21\"), \
             got TextString(\"another\")"
        ));

        // Query: an operation the case has not; but those it has, in its order.
        let (mut answer, compare) = step("QS-M-1-21", 1);
        let extension = Ttlv::new(Tag::Operation, Value::Enumeration(0x8000_0001));
        items(&mut answer, &PAYLOAD).insert(1, extension);
        assert_eq!(compare(&answer), Ok(()));
        items(&mut answer, &PAYLOAD).swap(0, 2);
        assert!(compare(&answer).is_err());
    }

    #[test]
    fn a_big_integer_is_compared_without_its_padding() {
        assert_eq!(trimmed(&[0, 0, 0, 0x7F]), [0x7F]);
        assert_eq!(trimmed(&[0, 0x80]), [0, 0x80]);
        assert_eq!(trimmed(&[0xFF, 0xFF, 0x80]), [0x80]);
        assert_eq!(trimmed(&[0xFF, 0x7F]), [0xFF, 0x7F]);
        assert_eq!(trimmed(&[0]), [0]);
    }

    /// A server that answers a case with one value changed, or one item
    /// left out, fails it, whatever the value and the item, unless the
    /// Profiles leave that one to the server: in every response of every
    /// case, some 80,000 answers that are not the case's.
    #[test]
    fn any_item_changed_or_left_out_is_a_difference_unless_permitted() {
        let (mut differences, mut permitted) = (0, 0);
        for file in case_files(Path::new(CASES)).unwrap() {
            // Seventeen are not read (`tests/replay.rs`).
            let Ok(case) = Case::load(&file) else {
                continue;
            };
            let mut known = Symbols::new();
            for (number, (request, response)) in case.steps.iter().enumerate() {
                request.fill(&mut known);
                let answer = response.fill(&mut known);
                let compare = |answer: &Ttlv| {
                    message(
                        response,
                        answer,
                        &case.name,
                        &mut known.clone(),
                        Sender::Server,
                    )
                };
                assert_eq!(compare(&answer), Ok(()), "{} {number}", case.name);
                let mut all = Vec::new();
                positions(&answer, &mut Vec::new(), &mut all);
                for position in all {
                    let tags: Vec<_> = (1..=position.len())
                        .map(|depth| at(&mut answer.clone(), &position[..depth]).tag)
                        .collect();
                    let is = |tags: &[Tag], tag| tags.iter().any(|t| tag == *t);
                    let what = format!("{} step {} {tags:?}", case.name, number + 1);

                    // The server's to choose: an item the rules say so of,
                    // or anything in it; who it says it is in the answer to
                    // Query; its time; and what a symbol stands for, but an
                    // identifier.
                    let free = tags.iter().any(|tag| is(&ANY_CONTENT, *tag))
                        || tags[1..] == [Tag::ResponsePayload, Tag::VendorIdentification]
                        || response.symbols.get(&position).is_some_and(|symbol| {
                            match now_offset(symbol) {
                                Some(offset) => offset == 0,
                                None => !symbol.contains("UNIQUE_IDENTIFIER"),
                            }
                        });
                    let mut changed = answer.clone();
                    if change(&mut at(&mut changed, &position).value) {
                        assert_eq!(compare(&changed).is_ok(), free, "changed: {what}");
                        *(if free {
                            &mut permitted
                        } else {
                            &mut differences
                        }) += 1;
                    }

                    // Inside an item that is the server's nothing is looked at.
                    let (last, above) = position.split_last().unwrap();
                    let free = is(&MAY_BE_MISSING, tags[tags.len() - 1])
                        || tags[..above.len()].iter().any(|tag| is(&ANY_CONTENT, *tag));
                    let mut without = answer.clone();
                    let Value::Structure(items) = &mut at(&mut without, above).value else {
                        unreachable!("it has an item");
                    };
                    items.remove(*last);
                    assert_eq!(compare(&without).is_ok(), free, "left out: {what}");
                    *(if free {
                        &mut permitted
                    } else {
                        &mut differences
                    }) += 1;
                }
            }
        }
        println!("{differences} differences found, {permitted} variations permitted");
        assert!(differences > 75_000 && permitted > 5_000);
    }
}
