//! The rules applied to a request message: first what fills omitted fields,
//! then what allows and denies, where the first refusal wins
//! (decision 0036, point 3; in warn mode every rule is looked at, so that
//! everything is reported). Only the request is looked at: a rule about the
//! object a request uses (*Encrypt* names a key, not its algorithm) is not
//! in this version of the layer.

use std::borrow::Cow;

use kmipkit::Version;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::{Enumeration, ObjectType, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};

use crate::names;
use crate::policy::{Effect, Makes, Policy, Recipe, Rule, Values};

/// What one batch item says about itself: what a rule's scope is compared
/// with.
pub(crate) struct Item<'a> {
    version: Option<Version>,
    operation: Option<Operation>,
    payload: &'a [Ttlv],
    object_types: Vec<ObjectType>,
}

impl<'a> Item<'a> {
    /// `item`, of a message in `version` (`None`: any version, for the
    /// check of a recipe).
    pub(crate) fn of(item: &'a RequestBatchItem, version: Option<Version>) -> Item<'a> {
        let operation = item.operation.known();
        let payload = &item.payload[..];
        let object_types = match operation {
            _ if makes_pair(operation) => vec![ObjectType::PrivateKey, ObjectType::PublicKey],
            // What these make is in no field: KMIP says it.
            Some(Operation::ReKey) => vec![ObjectType::SymmetricKey],
            Some(Operation::Certify | Operation::ReCertify) => vec![ObjectType::Certificate],
            _ => values(payload, Tag::ObjectType, false)
                .into_iter()
                .filter_map(|value| match value {
                    Value::Enumeration(number) => ObjectType::from_value(*number),
                    _ => None,
                })
                .collect(),
        };
        Item {
            version,
            operation,
            payload,
            object_types,
        }
    }
}

/// Whether `operation` makes a private and a public key.
fn makes_pair(operation: Option<Operation>) -> bool {
    matches!(
        operation,
        Some(Operation::CreateKeyPair | Operation::ReKeyKeyPair)
    )
}

/// The operations that make an object, and whose attributes a rule may
/// fill in. A *Locate* has attributes too, but they are what it searches
/// for: filling one in would narrow the search without the program knowing.
const MAKING: [Operation; 7] = [
    Operation::Create,
    Operation::CreateKeyPair,
    Operation::Register,
    Operation::DeriveKey,
    Operation::ReKey,
    Operation::ReKeyKeyPair,
    Operation::Import,
];

/// Whether `operation` makes an object: one of [`MAKING`].
pub(crate) fn makes_object(operation: Option<Operation>) -> bool {
    operation.is_some_and(|operation| MAKING.contains(&operation))
}

/// Whether `item` says how a key comes wrapped, and `tag` is the algorithm:
/// there it is that of another key, the one that wraps it (KMIP 2.1 §3.3).
fn of_the_wrapping(item: &Ttlv, tag: Tag) -> bool {
    tag == Tag::CryptographicAlgorithm && item.tag.known() == Some(Tag::KeyWrappingData)
}

/// Every value of `tag` in `items` and in the structures inside them, but
/// a guard's mark ([`crate::tag`]), which rules do not see, and with `own` the
/// algorithm of the key that wraps the one of the request. A
/// *Name* (and a *Rotate Name*) is a structure up to KMIP 2.1, whose text
/// is its *Name Value* (*Rotate Name Value*), and a Text String in 3.0:
/// either way its value is its text.
fn values<'a>(items: impl IntoIterator<Item = &'a Ttlv>, tag: Tag, own: bool) -> Vec<&'a Value> {
    let mut found = Vec::new();
    for item in items {
        if crate::tag::is_mark(item) || (own && of_the_wrapping(item, tag)) {
            continue;
        }
        if item.tag.known() == Some(tag) {
            match (&item.value, tag) {
                (Value::Structure(children), Tag::Name | Tag::RotateName) => {
                    let text = if tag == Tag::Name {
                        Tag::NameValue
                    } else {
                        Tag::RotateNameValue
                    };
                    found.extend(
                        children
                            .iter()
                            .filter(|child| child.tag.known() == Some(text))
                            .map(|child| &child.value),
                    );
                }
                (value, _) => found.push(value),
            }
        }
        if let Value::Structure(children) = &item.value {
            found.extend(values(children, tag, own));
        }
    }
    found
}

/// Whether `item` is or holds a field `tag`, a guard's mark too: an object has
/// one *Description*, so a rule does not fill in another.
fn holds(item: &Ttlv, tag: Tag) -> bool {
    item.tag.known() == Some(tag)
        || matches!(&item.value, Value::Structure(children)
            if !of_the_wrapping(item, tag) && children.iter().any(|child| holds(child, tag)))
}

/// The part of `item` a rule looks at: all of it, except in a request that
/// makes a key pair, where a rule whose `object_types` names one key only
/// does not look at the other key's own attributes.
fn searched<'a>(rule: &Rule, item: &Item<'a>) -> Vec<&'a Ttlv> {
    let other = one_key(rule, item.operation).map(|(_, other)| other);
    item.payload
        .iter()
        .filter(|field| other.is_none() || field.tag.known() != other)
        .collect()
}

/// Every value of `tag` that `rule` looks at in `item`. A rule with
/// `operations` or `object_types` is about the key of the request, and so is
/// the scope of any rule: neither takes the algorithm of the key that wraps it
/// for its own. A rule with neither is about all that the request says.
fn seen<'a>(rule: &Rule, item: &Item<'a>, tag: Tag) -> Vec<&'a Value> {
    let limited = !rule.operations.is_empty() || !rule.object_types.is_empty();
    values(searched(rule, item), tag, limited || tag != rule.field)
}

/// In a request that makes a key pair, for a rule whose `object_types`
/// names one key only: the structure of that key's own attributes, and of
/// the other's.
fn one_key(rule: &Rule, operation: Option<Operation>) -> Option<(Tag, Tag)> {
    let private = rule.object_types.contains(&ObjectType::PrivateKey);
    let public = rule.object_types.contains(&ObjectType::PublicKey);
    match (makes_pair(operation), private, public) {
        (true, true, false) => Some((Tag::PrivateKeyAttributes, Tag::PublicKeyAttributes)),
        (true, false, true) => Some((Tag::PublicKeyAttributes, Tag::PrivateKeyAttributes)),
        _ => None,
    }
}

/// Whether `rule` applies to `item`. A scope the request does not show
/// (no *Object Type*, no *Name*) does not apply, nor a rule on a field the
/// version of the message does not have: it can be neither required nor
/// filled in.
pub(crate) fn in_scope(rule: &Rule, item: &Item<'_>) -> bool {
    if item
        .version
        .is_some_and(|version| !rule.field.is_defined_in(version))
    {
        return false;
    }
    let operation = rule.operations.is_empty()
        || item
            .operation
            .is_some_and(|operation| rule.operations.contains(&operation));
    let object_type = rule.object_types.is_empty()
        || item
            .object_types
            .iter()
            .any(|object_type| rule.object_types.contains(object_type));
    let name = rule.names.is_empty()
        || seen(rule, item, Tag::Name)
            .into_iter()
            .filter_map(names::text)
            .any(|name| rule.names.iter().any(|pattern| names::glob(pattern, name)));
    let when = rule.when.iter().all(|(field, listed)| {
        seen(rule, item, *field)
            .into_iter()
            .any(|value| among(*field, listed, value, false))
    });
    operation && object_type && name && when
}

/// The fields `rule` looks at, if it can apply to an `operation` that makes
/// an object of the type `object_type` in `version`; none otherwise.
pub(crate) fn fields(
    rule: &Rule,
    operation: Operation,
    object_type: ObjectType,
    version: Version,
) -> Vec<Tag> {
    let applies = rule.field.is_defined_in(version)
        && (rule.operations.is_empty() || rule.operations.contains(&operation))
        && (rule.object_types.is_empty() || rule.object_types.contains(&object_type));
    if !applies {
        return Vec::new();
    }
    let name = (!rule.names.is_empty()).then_some(Tag::Name);
    let when = rule.when.iter().map(|(field, _)| *field);
    when.chain(name).chain([rule.field]).collect()
}

/// Whether `items` have a value of `tag`, where a rule looks for it.
pub(crate) fn has(items: &[Ttlv], tag: Tag) -> bool {
    !values(items, tag, false).is_empty()
}

/// Whether `value`, of `field`, is one of `values`. For a mask: whether every bit set is
/// one of them (`every`), or whether any is (`!every`).
fn among(field: Tag, values: &Values, value: &Value, every: bool) -> bool {
    let number = names::number(value);
    match (values, value) {
        (Values::Enumeration(known), Value::Enumeration(number)) => {
            known.iter().any(|(value, _)| value == number)
        }
        // A Key Wrapping Specification of KMIP 3.0 names an attribute by a text.
        (Values::Enumeration(known), Value::TextString(name))
            if field == Tag::AttributeReference =>
        {
            known.iter().any(|(_, text)| text == name)
        }
        (Values::Mask(bits, _), Value::Integer(set)) => {
            let set = *set as u32;
            if every {
                set & !bits == 0
            } else {
                set & bits != 0
            }
        }
        (Values::Numbers(numbers), _) => number.is_some_and(|n| numbers.contains(&n)),
        (Values::Range { at_least, at_most }, _) => number.is_some_and(|n| {
            at_least.is_none_or(|low| n >= low) && at_most.is_none_or(|high| n <= high)
        }),
        // A field whose type is not known (`policy::scalar_of`) may hold a
        // number, a boolean or bytes, and an identifier a value of its
        // enumeration.
        (Values::Texts(patterns), value) => {
            let shown =
                number.is_some() || matches!(value, Value::Boolean(_) | Value::Enumeration(_));
            let text = match names::text(value) {
                // Not copied: it may be a secret.
                Some(text) => Cow::Borrowed(text),
                None if shown => Cow::Owned(names::show(field, value)),
                None => {
                    return patterns
                        .iter()
                        .any(|written| names::is_bytes(written, value));
                }
            };
            patterns.iter().any(|pattern| {
                names::glob(pattern, &text) || number.is_some_and(|n| pattern.parse() == Ok(n))
            })
        }
        (Values::Booleans(flags), Value::Boolean(flag)) => flags.contains(flag),
        _ => false,
    }
}

/// Why `rule` refuses `item`, if it does: for `allow`, `deny` and
/// `require` in scope.
pub(crate) fn refusal(rule: &Rule, item: &Item<'_>) -> Option<String> {
    if !in_scope(rule, item) {
        return None;
    }
    let field = rule.field.name();
    let found = seen(rule, item, rule.field);
    match &rule.effect {
        Effect::Allow(allowed) => found
            .into_iter()
            .find(|value| !among(rule.field, allowed, value, true))
            .map(|value| {
                format!(
                    "{field} {} is not allowed (allowed: {})",
                    names::told(rule.field, value),
                    allowed.show()
                )
            }),
        Effect::Deny(denied) => found
            .into_iter()
            .find(|value| among(rule.field, denied, value, false))
            .map(|value| format!("{field} {} is denied", names::told(rule.field, value))),
        // Re-key copies the attributes of the key, and Re-certify those of
        // the certificate: what the request leaves out is not missing,
        // unless the rule is about that request.
        Effect::Require
            if matches!(
                item.operation,
                Some(Operation::ReKey | Operation::ReKeyKeyPair | Operation::ReCertify)
            ) && rule.operations.is_empty()
                && names::is_attribute(rule.field) =>
        {
            None
        }
        Effect::Require => found.is_empty().then(|| format!("{field} is required")),
        Effect::Warn(_) | Effect::Fill(_) => None,
    }
}

/// What `rule` warns of in `item`, if anything.
fn warning(rule: &Rule, item: &Item<'_>) -> Option<String> {
    let Effect::Warn(listed) = &rule.effect else {
        return None;
    };
    if !in_scope(rule, item) {
        return None;
    }
    seen(rule, item, rule.field)
        .into_iter()
        .find(|value| among(rule.field, listed, value, false))
        .map(|value| {
            format!(
                "{} {} is discouraged",
                rule.field.name(),
                names::told(rule.field, value)
            )
        })
}

/// The structure of a payload attributes are added to: *Attributes*, or
/// *Common Attributes* in a *Create Key Pair*.
pub(crate) fn attributes(payload: &mut [Ttlv]) -> Option<&mut Vec<Ttlv>> {
    structure(payload, &[Tag::Attributes, Tag::CommonAttributes])
}

/// The first structure of a payload with one of `tags`, if it has one.
fn structure<'p>(payload: &'p mut [Ttlv], tags: &[Tag]) -> Option<&'p mut Vec<Ttlv>> {
    payload.iter_mut().find_map(|item| match &mut item.value {
        Value::Structure(children) if item.tag.known().is_some_and(|tag| tags.contains(&tag)) => {
            Some(children)
        }
        _ => None,
    })
}

/// One thing a rule did or found, as [`crate::Finding`] reports it.
pub(crate) struct Found {
    /// The name of the policy of the rule.
    pub(crate) owner: String,
    pub(crate) rule: String,
    pub(crate) what: What,
    pub(crate) operation: Option<Operation>,
    pub(crate) message: String,
}

/// What a rule did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum What {
    Refused,
    Warned,
    Filled,
}

/// What the policy says of a message: the refusals (the first only, unless
/// every rule was asked for); the message with the fields filled in, if any
/// was; and everything else found.
pub(crate) struct Outcome {
    pub(crate) refused: Vec<Found>,
    pub(crate) filled: Option<RequestMessage>,
    pub(crate) found: Vec<Found>,
}

/// Applies the rules of `policy` that `applies` keeps to `message`. With
/// `every`, every rule of every request is looked at, past a refusal: what
/// warn mode reports.
pub(crate) fn evaluate(
    policy: &Policy,
    message: &RequestMessage,
    every: bool,
    applies: impl Fn(&Rule) -> bool,
) -> Outcome {
    let version = message.header.version;
    let rules: Vec<&Rule> = policy.rules.iter().filter(|rule| applies(rule)).collect();
    let mut found = Vec::new();
    // First pass: what fills omitted fields.
    let mut filled = message.clone();
    let mut any_filled = false;
    for item in &mut filled.batch_items {
        for rule in &rules {
            let Effect::Fill(value) = &rule.effect else {
                continue;
            };
            let view = Item::of(item, Some(version));
            let making = view
                .operation
                .is_some_and(|operation| MAKING.contains(&operation));
            // A value this version does not have (a type it writes
            // otherwise, an algorithm of a later version) is not added.
            let readable = names::attribute_in(value, version);
            if !making
                || !readable
                || !in_scope(rule, &view)
                || searched(rule, &view)
                    .into_iter()
                    .any(|field| holds(field, rule.field))
            {
                continue;
            }
            let operation = view.operation;
            // A rule on one key of a pair fills that key's attributes in,
            // not those common to both.
            let target = match one_key(rule, operation) {
                Some((own, _)) => structure(&mut item.payload, &[own]),
                None => attributes(&mut item.payload),
            };
            if let Some(attributes) = target {
                let Ok(added) = names::attribute_for(value, version) else {
                    continue;
                };
                attributes.push(added);
                any_filled = true;
                found.push(Found {
                    owner: rule.owner.clone(),
                    rule: rule.id.clone(),
                    what: What::Filled,
                    operation,
                    message: format!(
                        "{} filled in: {}",
                        rule.field.name(),
                        names::told(rule.field, &value.value)
                    ),
                });
            }
        }
    }
    // Second pass, on what will be sent: what allows, denies and warns.
    let mut refused = Vec::new();
    'items: for item in &filled.batch_items {
        let view = Item::of(item, Some(version));
        for rule in &rules {
            if let Some(message) = warning(rule, &view) {
                found.push(Found {
                    owner: rule.owner.clone(),
                    rule: rule.id.clone(),
                    what: What::Warned,
                    operation: view.operation,
                    message: with_reason(message, rule),
                });
            }
            if let Some(message) = refusal(rule, &view) {
                refused.push(Found {
                    owner: rule.owner.clone(),
                    rule: rule.id.clone(),
                    what: What::Refused,
                    operation: view.operation,
                    message: with_reason(message, rule),
                });
                if !every {
                    break 'items;
                }
            }
        }
    }
    Outcome {
        refused,
        filled: any_filled.then_some(filled),
        found,
    }
}

/// `message` and the reason of `rule`, on one line.
pub(crate) fn with_reason(message: String, rule: &Rule) -> String {
    match &rule.reason {
        Some(reason) => names::one_line(&format!("{message}: {reason}")),
        None => names::one_line(&message),
    }
}

/// The message a recipe makes in `version`, as `Guard::create_key` sends
/// it: a *Create*, or a *Create Key Pair*, with a name of the program's
/// (`name`, and for a key pair `name` and `name` with
/// [`PUBLIC_SUFFIX`](crate::PUBLIC_SUFFIX)).
pub(crate) fn recipe_message(recipe: &Recipe, version: Version, name: &str) -> RequestMessage {
    let named = |text: String| {
        if version == Version::V3_0 {
            Ttlv::new(Tag::Name, Value::TextString(text))
        } else {
            Ttlv::structure(
                Tag::Name,
                vec![
                    Ttlv::new(Tag::NameValue, Value::TextString(text)),
                    // Uninterpreted Text String.
                    Ttlv::new(Tag::NameType, Value::Enumeration(1)),
                ],
            )
        }
    };
    let with = |items: &[Ttlv], name: Option<String>| {
        let mut items: Vec<Ttlv> = items
            .iter()
            .map(|item| names::attribute_for(item, version).unwrap_or_else(|_| item.clone()))
            .collect();
        items.extend(name.map(named));
        items
    };
    match recipe.makes {
        Makes::Object(_) => creation(
            version,
            recipe.makes,
            with(&recipe.attributes, Some(name.to_string())),
            Vec::new(),
            Vec::new(),
        ),
        Makes::KeyPair => creation(
            version,
            recipe.makes,
            with(&recipe.attributes, None),
            with(&recipe.private_key_attributes, Some(name.to_string())),
            with(
                &recipe.public_key_attributes,
                Some(format!("{name}{}", crate::PUBLIC_SUFFIX)),
            ),
        ),
    }
}

/// A *Create* with `attributes`, or a *Create Key Pair* with them as its
/// *Common Attributes* and each key's own.
pub(crate) fn creation(
    version: Version,
    makes: Makes,
    attributes: Vec<Ttlv>,
    private: Vec<Ttlv>,
    public: Vec<Ttlv>,
) -> RequestMessage {
    let item = match makes {
        Makes::Object(object_type) => RequestBatchItem::new(
            Operation::Create,
            vec![
                Ttlv::new(Tag::ObjectType, Value::Enumeration(object_type.value())),
                Ttlv::structure(Tag::Attributes, attributes),
            ],
        ),
        Makes::KeyPair => RequestBatchItem::new(
            Operation::CreateKeyPair,
            vec![
                Ttlv::structure(Tag::CommonAttributes, attributes),
                Ttlv::structure(Tag::PrivateKeyAttributes, private),
                Ttlv::structure(Tag::PublicKeyAttributes, public),
            ],
        ),
    };
    RequestMessage::new(version, vec![item])
}
