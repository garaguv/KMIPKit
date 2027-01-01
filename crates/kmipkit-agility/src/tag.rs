//! The mark a guard leaves on each object made under its policies: which
//! policies, in which versions, and which recipe (decision 0037). One
//! attribute, written the same way every time, so that a *Locate* by it
//! finds the objects made under the same set.

use std::sync::Arc;

use kmipkit::Version;
use kmipkit::protocol::attributes::{ApplicationSpecificInformation, Attribute, VendorAttribute};
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::operations::AttributeReference;
use kmipkit::spec::{Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};

use crate::{Policy, Recipe};

/// The *Application Namespace* of the mark.
pub const TAG_NAMESPACE: &str = "kmipkit-agility";

/// The *Vendor Identification* and *Attribute Name* of the mark, with
/// [`PolicyTag::VendorAttribute`].
pub const TAG_VENDOR: (&str, &str) = ("kmipkit", "agility-policy");

/// Where a guard writes the policies an object was made under
/// ([`Guard::set_tag`](crate::Guard::set_tag)).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyTag {
    /// *Application Specific Information*, *Application Namespace*
    /// [`TAG_NAMESPACE`]: the attribute KMIP has for what an application
    /// attaches to an object. The default.
    #[default]
    ApplicationSpecificInformation,
    /// A *Vendor Attribute*, [`TAG_VENDOR`], for a server that refuses the
    /// other.
    VendorAttribute,
    /// *Description*, only if the request has none. A key
    /// [`create_key`](crate::Guard::create_key) makes has the mark there,
    /// so a `fill` rule on *Description* adds nothing to it.
    Description,
    /// No mark.
    Off,
}

/// A policy an object was made under, as its mark names it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MarkedPolicy {
    /// Its name.
    pub name: String,
    /// Its [version](Policy::version).
    pub version: String,
    /// Its [serial](Policy::serial).
    pub serial: u64,
}

/// The text of the mark: `{"policies":[{"name":…,"version":…,"serial":…}],"recipe":…}`,
/// the policies by name, `recipe` only for a key made by one. `None`
/// without a policy in force.
pub(crate) fn text(members: &[Arc<Policy>], recipe: Option<&str>) -> Option<String> {
    if members.is_empty() {
        return None;
    }
    let json = |text: &str| serde_json::Value::from(text).to_string();
    let mut sorted: Vec<&Policy> = members.iter().map(AsRef::as_ref).collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let policies: Vec<String> = sorted
        .iter()
        .map(|policy| {
            format!(
                "{{\"name\":{},\"version\":{},\"serial\":{}}}",
                json(&policy.name),
                json(&policy.version),
                policy.serial
            )
        })
        .collect();
    let recipe = recipe.map_or(String::new(), |recipe| {
        format!(",\"recipe\":{}", json(recipe))
    });
    Some(format!("{{\"policies\":[{}]{recipe}}}", policies.join(",")))
}

/// The mark as an attribute.
pub(crate) fn attribute(tag: PolicyTag, text: String) -> Option<Attribute> {
    match tag {
        PolicyTag::ApplicationSpecificInformation => {
            Some(Attribute::ApplicationSpecificInformation(
                ApplicationSpecificInformation::new(TAG_NAMESPACE.to_string())
                    .with(|made| made.data = Some(text)),
            ))
        }
        PolicyTag::VendorAttribute => Some(Attribute::Vendor(VendorAttribute::new(
            (TAG_VENDOR.0.to_string(), TAG_VENDOR.1.to_string()),
            Value::TextString(text),
        ))),
        PolicyTag::Description => Some(Attribute::Description(text)),
        PolicyTag::Off => None,
    }
}

fn text_of(children: &[Ttlv], tag: Tag) -> Option<&str> {
    children
        .iter()
        .find_map(|child| match (&child.value, child.tag.known()) {
            (Value::TextString(text), Some(found)) if found == tag => Some(text.as_str()),
            _ => None,
        })
}

/// Whether `item` is a guard's mark, by where it is and what it says: rules do
/// not see it, so that a rule on *Application Specific Information* or
/// *Description* cannot refuse it, nor be satisfied by it.
pub(crate) fn is_mark(item: &Ttlv) -> bool {
    match (item.tag.known(), &item.value) {
        (Some(Tag::ApplicationSpecificInformation), Value::Structure(children)) => {
            text_of(children, Tag::ApplicationNamespace) == Some(TAG_NAMESPACE)
                && text_of(children, Tag::ApplicationData).is_some_and(is_mark_text)
        }
        (Some(Tag::Attribute), Value::Structure(children)) => {
            text_of(children, Tag::VendorIdentification) == Some(TAG_VENDOR.0)
                && text_of(children, Tag::AttributeName) == Some(TAG_VENDOR.1)
                && text_of(children, Tag::AttributeValue).is_some_and(is_mark_text)
        }
        (Some(Tag::Description), Value::TextString(text)) => is_mark_text(text),
        _ => false,
    }
}

/// Whether `text` is a mark. One that only starts like it is the program's, and
/// rules see it.
fn is_mark_text(text: &str) -> bool {
    parse(text).is_some()
}

/// The policies and the recipe the mark `text` names, if it is one: the
/// JSON object [`text`] writes, with its keys and nothing else.
pub(crate) fn parse(text: &str) -> Option<(Vec<MarkedPolicy>, Option<String>)> {
    use serde_json::Value as Json;
    let Ok(Json::Object(mark)) = serde_json::from_str::<Json>(text) else {
        return None;
    };
    let policy = |policy: &Json| {
        let policy = policy.as_object().filter(|policy| policy.len() == 3)?;
        Some(MarkedPolicy {
            name: policy.get("name")?.as_str()?.to_string(),
            version: policy.get("version")?.as_str()?.to_string(),
            serial: policy.get("serial")?.as_u64()?,
        })
    };
    let policies = mark.get("policies")?.as_array()?;
    let policies: Vec<MarkedPolicy> = policies.iter().map(policy).collect::<Option<_>>()?;
    let recipe = match mark.get("recipe") {
        None => None,
        Some(recipe) => Some(recipe.as_str()?.to_string()),
    };
    (!policies.is_empty() && mark.len() == 1 + usize::from(recipe.is_some()))
        .then_some((policies, recipe))
}

/// For the program `kmipkit` too: the recipe of a key whose mark names the policies `marked` and
/// `recipe`, as it is now: that of one of `policies` that the mark names, in any version, since
/// a new one is the reason to replace a key. Another policy may have a recipe of that name.
#[doc(hidden)]
pub fn recipe_of<'a>(
    policies: &'a [Arc<Policy>],
    marked: &[MarkedPolicy],
    recipe: &str,
) -> Option<&'a Recipe> {
    policies
        .iter()
        .filter(|policy| marked.iter().any(|marked| marked.name == policy.name()))
        .find_map(|policy| policy.recipe(recipe))
}

/// The text of the mark in `attribute`, if it is one.
pub(crate) fn text_in(attribute: &Attribute) -> Option<&str> {
    match attribute {
        Attribute::ApplicationSpecificInformation(information)
            if information.namespace == TAG_NAMESPACE =>
        {
            Some(information.data.as_deref().unwrap_or_default())
        }
        Attribute::Vendor(vendor)
            if (
                vendor.vendor_identification.as_str(),
                vendor.attribute_name.as_str(),
            ) == TAG_VENDOR =>
        {
            match &vendor.attribute_value {
                Some(Value::TextString(text)) => Some(text),
                _ => Some(""),
            }
        }
        Attribute::Description(text) if is_mark_text(text) => Some(text),
        _ => None,
    }
}

/// Every place a mark may be written in.
pub(crate) const PLACES: [PolicyTag; 3] = [
    PolicyTag::ApplicationSpecificInformation,
    PolicyTag::VendorAttribute,
    PolicyTag::Description,
];

/// The text of the mark among `attributes`: the one where `place` writes
/// it, if there is one, since a rotation may have left an older one
/// elsewhere.
pub(crate) fn of(attributes: &[Attribute], place: PolicyTag) -> Option<&str> {
    let there = |attribute: &&Attribute| match attribute {
        Attribute::Vendor(_) => place == PolicyTag::VendorAttribute,
        other => tag_of(place).is_some_and(|tag| other.tag() == tag),
    };
    let marked = |attribute: &&Attribute| text_in(attribute).is_some();
    let mut marks = attributes.iter().filter(marked);
    let first = marks.clone().next();
    marks.find(there).or(first).and_then(text_in)
}

/// What to ask *Get Attributes* for to read the mark `tag` writes.
pub(crate) fn reference(tag: PolicyTag) -> Option<AttributeReference> {
    match tag {
        PolicyTag::VendorAttribute => Some(AttributeReference::Vendor {
            vendor_identification: TAG_VENDOR.0.to_string(),
            attribute_name: TAG_VENDOR.1.to_string(),
        }),
        tag => tag_of(tag).map(Into::into),
    }
}

/// The tag of the attribute the mark of `tag` is written in.
fn tag_of(tag: PolicyTag) -> Option<Tag> {
    match tag {
        PolicyTag::ApplicationSpecificInformation => Some(Tag::ApplicationSpecificInformation),
        PolicyTag::VendorAttribute => Some(Tag::Attribute),
        PolicyTag::Description => Some(Tag::Description),
        PolicyTag::Off => None,
    }
}

/// Whether `attributes` have the place `tag` writes in taken: a mark of
/// that kind already (the program's, or `create_key`'s), or, for
/// *Description*, which an object has one of, any.
pub(crate) fn taken(tag: PolicyTag, attributes: &[Ttlv]) -> bool {
    attributes.iter().any(|item| {
        item.tag.known() == tag_of(tag) && (tag == PolicyTag::Description || is_mark(item))
    })
}

/// Whether `attributes` have an attribute of the program's own where `tag`
/// writes (an *Application Specific Information* of another namespace, a
/// *Vendor Attribute* of another name): the request hook may only add
/// fields of tags the program did not write.
fn own(tag: PolicyTag, attributes: &[Ttlv]) -> bool {
    attributes
        .iter()
        .any(|item| item.tag.known() == tag_of(tag) && !is_mark(item))
}

/// Adds the mark `text` to each item of `message` that makes an object and
/// has attributes (*Attributes*, or the *Common Attributes* of a key
/// pair), unless its place is taken. Whether anything was added, and, for
/// each item not marked because the program wrote the attribute itself, its
/// operation and the attribute's name.
pub(crate) fn mark(
    message: &mut RequestMessage,
    tag: PolicyTag,
    text: &str,
) -> (bool, Vec<(Option<Operation>, &'static str)>) {
    let version: Version = message.header.version;
    let Some(added) = attribute(tag, text.to_string()).and_then(|mark| mark.encode(version).ok())
    else {
        return (false, Vec::new());
    };
    let mut any = false;
    let mut not_marked = Vec::new();
    for item in &mut message.batch_items {
        if !crate::engine::makes_object(item.operation.known()) {
            continue;
        }
        // In any list of attributes of the item: a key of a pair with the
        // program's own mark would have two otherwise.
        let lists = || {
            item.payload
                .iter()
                .filter_map(|list| match (list.tag.known(), &list.value) {
                    (
                        Some(
                            Tag::Attributes
                            | Tag::CommonAttributes
                            | Tag::PrivateKeyAttributes
                            | Tag::PublicKeyAttributes,
                        ),
                        Value::Structure(items),
                    ) => Some(items),
                    _ => None,
                })
        };
        if lists().any(|items| taken(tag, items)) {
            continue;
        }
        if lists().any(|items| own(tag, items)) {
            // A Description of the program's is `taken`: never here.
            let attribute = if tag == PolicyTag::VendorAttribute {
                "Vendor Attribute"
            } else {
                "Application Specific Information"
            };
            not_marked.push((item.operation.known(), attribute));
            continue;
        }
        if let Some(attributes) = crate::engine::attributes(&mut item.payload) {
            attributes.push(added.clone());
            any = true;
        }
    }
    (any, not_marked)
}
