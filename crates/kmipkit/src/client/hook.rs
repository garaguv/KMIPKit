//! A function that sees every request message before it leaves: see
//! [`ClientBuilder::request_hook`](super::ClientBuilder::request_hook).

use std::borrow::Cow;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use super::Error;
use crate::Version;
use crate::logging;
use crate::protocol::message::RequestMessage;
use crate::protocol::{self, fields};
use crate::spec::{self, Enumeration};
use crate::ttlv::{Ttlv, Value};

/// What a request hook says of a request message
/// ([`ClientBuilder::request_hook`](super::ClientBuilder::request_hook)).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// Send the message as it is.
    Send,
    /// Do not send it. The call fails with [`Error::Refused`], whose message
    /// carries this reason.
    Refuse(String),
    /// Send this message instead: the same message with fields added. Only
    /// its batch items are taken (the header stays the client's, with its
    /// credentials), and they may only add to what the program wrote: every
    /// field of the original stays, with the same value and in the same
    /// order, and fields may be added between them, also inside structures;
    /// the batch keeps its number of items. Anything else fails the call
    /// with [`Error::Refused`], and a field the connection's KMIP version
    /// does not have fails it with [`Error::InvalidRequest`]. In both cases
    /// nothing is sent.
    Fill(RequestMessage),
}

/// The function a client asks. Shared by the clients of a pool.
#[derive(Clone)]
pub(crate) struct Hook(Arc<dyn Fn(&RequestMessage) -> Verdict + Send + Sync>);

impl Hook {
    pub(crate) fn new(
        function: impl Fn(&RequestMessage) -> Verdict + Send + Sync + 'static,
    ) -> Hook {
        Hook(Arc::new(function))
    }

    /// What the hook says of `message`, as the message to send. The hook is
    /// shown the message without the header's credentials: it decides on
    /// what is asked, not on who asks. One that panics refuses the request: in
    /// a task of several, the panic would lose what those before it made.
    pub(crate) fn apply<'m>(
        &self,
        message: &'m RequestMessage,
    ) -> Result<Cow<'m, RequestMessage>, Error> {
        let mut shown = message.clone();
        shown.header.credentials.clear();
        let verdict = catch_unwind(AssertUnwindSafe(|| (self.0)(&shown))).unwrap_or_else(|panic| {
            log::error!(target: logging::CLIENT, "the request hook failed; the request is refused");
            let why = (panic.downcast_ref::<&str>().copied())
                .or_else(|| panic.downcast_ref::<String>().map(String::as_str));
            let why = why.map_or_else(String::new, |why| format!(": {why}"));
            Verdict::Refuse(format!("the request hook failed{why}"))
        });
        match verdict {
            Verdict::Send => Ok(Cow::Borrowed(message)),
            Verdict::Refuse(reason) => Err(Error::Refused(reason)),
            Verdict::Fill(filled) => {
                let changed = || {
                    Error::Refused(
                        "the request hook gave back a request that changes what the program \
                         wrote; it may only add fields"
                            .to_string(),
                    )
                };
                // One answer is read for each item the program sent.
                if filled.batch_items.len() != message.batch_items.len() {
                    return Err(changed());
                }
                let mut sent = message.clone();
                sent.batch_items = filled.batch_items;
                let original = message.encode().map_err(Error::InvalidRequest)?;
                let candidate = sent.encode().map_err(Error::InvalidRequest)?;
                if !extends(&original, &candidate) {
                    return Err(changed());
                }
                // The encoder writes a payload as it is: what the hook added
                // is checked against the version here.
                check_added(&original, &candidate, message.header.version)
                    .map_err(Error::InvalidRequest)?;
                Ok(Cow::Owned(sent))
            }
        }
    }
}

impl fmt::Debug for Hook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hook")
    }
}

/// Whether `filled` is `original` with items added: the same tag; for a
/// structure, every child of `original`, in order, extended by a child of
/// `filled`, with other children of `filled` between them; for anything
/// else, the same value.
///
/// An added child never has the tag of a child the program wrote in that
/// structure: a second Unique Identifier or Cryptographic Algorithm, ahead
/// of the program's, would be read by a server that takes the first, and
/// change the program's choice without changing its field.
pub(crate) fn extends(original: &Ttlv, filled: &Ttlv) -> bool {
    if original.tag != filled.tag {
        return false;
    }
    match (&original.value, &filled.value) {
        (Value::Structure(before), Value::Structure(after)) => {
            let written: Vec<_> = before.iter().map(|child| child.tag).collect();
            let mut after = after.iter();
            for child in before {
                loop {
                    let Some(candidate) = after.next() else {
                        return false;
                    };
                    if extends(child, candidate) {
                        break;
                    }
                    if written.contains(&candidate.tag) {
                        return false;
                    }
                }
            }
            after.all(|added| !written.contains(&added.tag))
        }
        (before, after) => before == after,
    }
}

/// Fails if a field `filled` adds to `original`, matched as [`extends`]
/// matches them, or a field inside one, does not exist in `version`.
fn check_added(original: &Ttlv, filled: &Ttlv, version: Version) -> Result<(), protocol::Error> {
    let (Value::Structure(before), Value::Structure(after)) = (&original.value, &filled.value)
    else {
        return Ok(());
    };
    let mut after = after.iter();
    for child in before {
        for candidate in after.by_ref() {
            if extends(child, candidate) {
                check_added(child, candidate, version)?;
                break;
            }
            check_all(candidate, version)?;
        }
    }
    after.try_for_each(|added| check_all(added, version))
}

/// Fails if `item`, its value if it is one of an enumeration, or a field
/// inside it, does not exist in `version`.
fn check_all(item: &Ttlv, version: Version) -> Result<(), protocol::Error> {
    if let Some(tag) = item.tag.known() {
        fields::check_version(tag, version)?;
    }
    match &item.value {
        Value::Structure(children) => children
            .iter()
            .try_for_each(|child| check_all(child, version)),
        Value::Enumeration(value) => match item.tag.known().and_then(|tag| {
            let Some(spec::TagValues::Enumeration(values)) = spec::tag_values(tag) else {
                return None;
            };
            (!(values.is_defined_in)(*value, version)).then_some((tag, values))
        }) {
            Some((tag, values)) => Err(protocol::Error::NotInVersion {
                what: format!(
                    "{} {}",
                    tag.name(),
                    (values.spec_name_of)(*value).unwrap_or_default()
                ),
                version,
            }),
            None => Ok(()),
        },
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::Tag;

    fn text(tag: Tag, value: &str) -> Ttlv {
        Ttlv::new(tag, Value::TextString(value.to_string()))
    }

    fn number(tag: Tag, value: i32) -> Ttlv {
        Ttlv::new(tag, Value::Integer(value))
    }

    #[test]
    fn adding_fields_extends_and_changing_one_does_not() {
        let original = Ttlv::structure(
            Tag::Attributes,
            vec![
                text(Tag::Name, "a"),
                Ttlv::structure(
                    Tag::CryptographicParameters,
                    vec![number(Tag::TagLength, 16)],
                ),
            ],
        );
        let filled = Ttlv::structure(
            Tag::Attributes,
            vec![
                number(Tag::CryptographicLength, 256),
                text(Tag::Name, "a"),
                Ttlv::structure(
                    Tag::CryptographicParameters,
                    vec![number(Tag::TagLength, 16), number(Tag::IvLength, 96)],
                ),
            ],
        );
        assert!(extends(&original, &original));
        assert!(extends(&original, &filled));
        assert!(!extends(&filled, &original), "a field was taken away");

        let changed = Ttlv::structure(
            Tag::Attributes,
            vec![
                text(Tag::Name, "b"),
                Ttlv::structure(
                    Tag::CryptographicParameters,
                    vec![number(Tag::TagLength, 16)],
                ),
            ],
        );
        assert!(!extends(&original, &changed), "a value was changed");

        let reordered = Ttlv::structure(
            Tag::Attributes,
            vec![
                Ttlv::structure(
                    Tag::CryptographicParameters,
                    vec![number(Tag::TagLength, 16)],
                ),
                text(Tag::Name, "a"),
            ],
        );
        assert!(!extends(&original, &reordered), "the order was changed");
        assert!(
            !extends(&text(Tag::Name, "a"), &text(Tag::ObjectGroup, "a")),
            "another tag"
        );

        // A second field of a tag the program wrote, before or after its
        // own: a server could read either.
        let destroy = Ttlv::structure(Tag::RequestPayload, vec![text(Tag::UniqueIdentifier, "A")]);
        for twice in [
            vec![
                text(Tag::UniqueIdentifier, "B"),
                text(Tag::UniqueIdentifier, "A"),
            ],
            vec![
                text(Tag::UniqueIdentifier, "A"),
                text(Tag::UniqueIdentifier, "B"),
            ],
        ] {
            let filled = Ttlv::structure(Tag::RequestPayload, twice);
            assert!(!extends(&destroy, &filled), "a field given twice");
        }
        let second_length = Ttlv::structure(
            Tag::Attributes,
            vec![
                number(Tag::CryptographicLength, 128),
                text(Tag::Name, "a"),
                Ttlv::structure(
                    Tag::CryptographicParameters,
                    vec![number(Tag::TagLength, 16)],
                ),
            ],
        );
        assert!(
            extends(&original, &second_length),
            "a field the program did not write"
        );
        let second_name = Ttlv::structure(
            Tag::Attributes,
            vec![
                text(Tag::Name, "a"),
                text(Tag::Name, "b"),
                Ttlv::structure(
                    Tag::CryptographicParameters,
                    vec![number(Tag::TagLength, 16)],
                ),
            ],
        );
        assert!(!extends(&original, &second_name), "a second Name");
    }
}
