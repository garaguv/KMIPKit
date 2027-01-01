//! Which key is in use, and whether the one that *Re-key* makes of it is as it should be:
//! the one rule for [`Client::rotate_key`](super::Client::rotate_key) and for the keys of a
//! policy, in `kmipkit-agility`. Nothing here destroys or revokes a key.

use std::collections::HashSet;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::flow::LOOKS;
use crate::Version;
use crate::pages::{After, Pages};
use crate::protocol::Identifier;
use crate::protocol::attributes::{Attribute, Name};
use crate::protocol::operations::{
    ActivateRequest, AttributeReference, GetAttributesRequest, GetAttributesResponse,
    LocateRequest, Operation, ReKeyKeyPairRequest, ReKeyRequest,
};
use crate::spec::{
    self, CryptographicUsageMask, Enumeration, LinkType, Mask, ObjectType, State, Tag,
};
use crate::ttlv::{Ttlv, Value};

/// A client of any kind, for which each of these is written once. The future of a
/// synchronous one never waits.
#[allow(async_fn_in_trait)] // for the crates of this library
pub trait Asks {
    /// Why a request has no answer.
    type Failed: fmt::Display;

    fn version(&self) -> Version;

    /// Sends a request; an attribute of its answer that cannot be read is set apart.
    async fn ask_for<O: Operation>(&mut self, request: &O) -> Result<O::Response, Self::Failed>;

    /// Whether nothing more is to be asked for.
    fn is_lost(failed: &Self::Failed) -> bool;

    /// Whether what changes the new key did not leave, since the connection on which the key
    /// was read is lost: it is read again on another one. Of a client that does not keep to
    /// one, never.
    fn is_read_again(_: &Self::Failed) -> bool {
        false
    }

    /// What is read of a new key besides, for [`is_made`](Asks::is_made).
    fn to_prove(&self) -> &'static [Tag] {
        &[]
    }

    /// Whether the new key, of which this was read, is the one that the *Re-key* made, and
    /// not another with its identifier in another server; `named`, that it has the names of
    /// the old one. A client that does not keep to one connection does not ask.
    fn is_made(&self, _: &GetAttributesResponse, _named: bool) -> bool {
        true
    }
}

/// Why a key is not one that can be replaced, or is not the one that was to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// No *Active* key has the name.
    NotFound(String),
    /// More than one has: those that were found.
    Several(String, Vec<Identifier>),
    /// The server did not say something that has to be known, or what it says cannot be.
    NotKnown(String),
    /// The new key could not protect data.
    Expired(String),
    /// It is not what it has to be.
    NotSame(String),
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Why::NotFound(text)
        | Why::Several(text, _)
        | Why::NotKnown(text)
        | Why::Expired(text)
        | Why::NotSame(text)) = self;
        f.write_str(text)
    }
}

/// Why a search gave nothing.
#[derive(Debug)]
pub enum Stop<F> {
    Why(Why),
    Failed(F),
}

impl<F> From<F> for Stop<F> {
    fn from(failed: F) -> Stop<F> {
        Stop::Failed(failed)
    }
}

/// Whether a request is sent once only: it changes something.
pub fn only_once(operation: spec::Operation) -> bool {
    use spec::Operation as O;
    !matches!(operation, O::Locate | O::Get | O::GetAttributes | O::Query)
}

/// Whether a request changes an object that was looked at: it goes only where the look was
/// ([`Client::stays`](super::Client::stays)).
pub fn only_there(operation: spec::Operation) -> bool {
    use spec::Operation as O;
    matches!(
        operation,
        O::ReKey
            | O::ReKeyKeyPair
            | O::Activate
            | O::AddAttribute
            | O::ModifyAttribute
            | O::DeleteAttribute
    )
}

/// Something that is not as it should be after a key was replaced, although the new one
/// was made ([`RotatedKey::problems`](super::RotatedKey::problems)). From 2.0.0 on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyProblem {
    /// What it is, for a program to decide by.
    pub kind: KeyProblemKind,
    /// The same in words, with the identifier of the key.
    pub message: String,
}

impl fmt::Display for KeyProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// What a [`KeyProblem`] is. From 2.0.0 on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyProblemKind {
    /// The new key has not a name of the one it replaces, or not alone: another program
    /// rotated that one first, or the server does not move names.
    NameNotMoved,
    /// The new key is not *Active*.
    NotActive,
    /// The *Protect Stop Date* or the *Deactivation Date* of the new key has passed.
    Dates,
    /// Something could not be read, so it is not known to be right.
    Unread,
    /// The new key is not of the type, the algorithm, the length or the usage of the one it
    /// replaces; or it may leave the server, and that one could not; or the server answered
    /// with the one to replace. It was not activated.
    NotAsReplaced,
}

/// A value as people read it: the name of an enumeration value, the names of the bits of a
/// mask, a number, a text.
pub fn show(tag: Tag, value: &Value) -> String {
    match value {
        Value::Enumeration(number) => {
            spec::value_name(tag, *number).map_or_else(|| format!("{number:#x}"), str::to_string)
        }
        Value::Integer(bits) if spec::holds_mask(tag) => {
            let bits = *bits as u32;
            let names: Vec<String> = (0..32)
                .map(|shift| 1u32 << shift)
                .filter(|bit| bits & bit != 0)
                .map(|bit| {
                    spec::value_name(tag, bit).map_or_else(|| format!("{bit:#x}"), str::to_string)
                })
                .collect();
            format!("[{}]", names.join(", "))
        }
        Value::Boolean(flag) => flag.to_string(),
        Value::Structure(_) => "a structure".to_string(),
        value => match (number(value), text(value)) {
            (Some(number), _) => number.to_string(),
            (_, Some(text)) => text.to_string(),
            _ => "a value".to_string(),
        },
    }
}

/// The number a value is, if it is one: of seconds, if it is a date or a time.
pub fn number(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(number) => Some(i64::from(*number)),
        Value::LongInteger(number) | Value::DateTime(number) => Some(*number),
        Value::Interval(number) => Some(i64::from(*number)),
        _ => None,
    }
}

/// The text of a value written as text: a Text String, or one of the
/// Identifier, Reference and Name Reference of KMIP 3.0, in which 3.0
/// writes the *Unique Identifier* and the links that 2.x write as text.
pub fn text(value: &Value) -> Option<&str> {
    match value {
        Value::TextString(text)
        | Value::Identifier(text)
        | Value::Reference(text)
        | Value::NameReference(text) => Some(text),
        _ => None,
    }
}

/// What a *Locate* of these attributes finds, up to two objects, which is as many
/// as say that there is not only one; and if fewer came, why they may not be all
/// ([`Pages`]). A server that says how many there are is asked once.
pub async fn two<A: Asks>(
    client: &mut A,
    attributes: &[Attribute],
) -> Result<(Pages, Option<String>), A::Failed> {
    let (mut found, mut offset) = (Pages::default(), None);
    loop {
        let request = LocateRequest::default().with(|made| {
            made.maximum_items = Some(2);
            made.offset_items = offset;
            made.attributes = attributes.to_vec();
        });
        let page = client.ask_for(&request).await?;
        let after = found.add(page.unique_identifiers, page.located_items);
        match after {
            _ if found.ids.len() > 1 => return Ok((found, None)),
            After::Ask(next) => offset = Some(next),
            After::Whole => return Ok((found, None)),
            After::Part(why) => return Ok((found, Some(why))),
        }
    }
}

/// The attributes `wanted` of `id`, without those this version of KMIP
/// does not have. A link by a *Name Reference* is given with the identifier
/// of the object that has the name.
pub async fn attributes<A: Asks>(
    client: &mut A,
    id: &Identifier,
    wanted: impl IntoIterator<Item = AttributeReference>,
) -> Result<GetAttributesResponse, A::Failed> {
    let version = client.version();
    let exists = |reference: &AttributeReference| match reference {
        AttributeReference::Standard(tag) => {
            tag.known().is_some_and(|tag| tag.is_defined_in(version))
        }
        _ => true,
    };
    let request = GetAttributesRequest::default().with(|made| {
        made.unique_identifier = Some(id.clone());
        made.attribute_references = wanted.into_iter().filter(exists).collect();
    });
    let mut read = client.ask_for(&request).await?;
    // INTEROP
    // Date:     2026-12-15
    // Server:   Cosmian KMS 5.30.0
    // Change:   a Name that is a structure with nothing in it is no
    //           name, instead of one that cannot be read.
    // Reason:   it answers so for a key whose last Name was deleted:
    //           whether the old key of a migration still has its name
    //           could not be known.
    // Standard: KMIP 2.1, Get Attributes: an attribute that "has no
    //           value" "SHALL NOT be present in the returned response".
    // Tested:   `a_name_with_nothing_in_it_is_no_name`.
    read.unread_attributes.retain(|item| {
        item.tag != Tag::Name
            || !matches!(&item.value, Value::Structure(fields) if fields.is_empty())
    });
    for to in read.attributes.iter_mut().filter_map(link_to) {
        if let Identifier::Name(name) = &*to
            && let Some(id) = named(client, name).await?
        {
            *to = id;
        }
    }
    Ok(read)
}

/// The object that a *Name Reference* to `name` leads to: the one that has
/// that *Name* now (KMIP 3.0, section 4.35). It is looked for, since not every
/// server takes a *Name Reference* in a request. `None` if it is not known:
/// the object of a link may not exist.
pub async fn named<A: Asks>(client: &mut A, name: &str) -> Result<Option<Identifier>, A::Failed> {
    let found = match two(client, &[Attribute::Name(Name::new(name))]).await {
        Err(why) if A::is_lost(&why) => return Err(why),
        Err(_) | Ok((_, Some(_))) => return Ok(None),
        Ok((found, None)) => found.ids,
    };
    let mut own = None;
    for id in found {
        let request = GetAttributesRequest::default().with(|made| {
            made.unique_identifier = Some(id.clone());
            made.attribute_references = vec![Tag::Name.into(), Tag::State.into()];
        });
        let read = match client.ask_for(&request).await {
            Err(why) if A::is_lost(&why) => return Err(why),
            Err(_) => return Ok(None),
            Ok(read) => read.attributes,
        };
        // A server may ignore what a Locate asks for.
        let destroyed = matches!(
            state(&read),
            Some(State::Destroyed | State::DestroyedCompromised)
        );
        if !destroyed && names_in(&read).iter().any(|its| its == name) {
            if own.is_some() {
                return Ok(None);
            }
            own = Some(id);
        }
    }
    Ok(own)
}

/// The *State* among `attributes`.
pub fn state(attributes: &[Attribute]) -> Option<State> {
    attributes.iter().find_map(|attribute| match attribute {
        Attribute::State(state) => state.known(),
        _ => None,
    })
}

/// The time of this machine, in seconds since 1970.
pub fn today() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .unwrap_or(0)
}

pub fn date(read: &GetAttributesResponse, wanted: Tag) -> Option<i64> {
    read.attributes
        .iter()
        .filter(|attribute| attribute.tag() == wanted)
        .find_map(|attribute| match attribute {
            Attribute::InitialDate(date)
            | Attribute::ActivationDate(date)
            | Attribute::ProtectStopDate(date)
            | Attribute::DeactivationDate(date) => Some(*date),
            _ => None,
        })
}

/// Which of `tags` the server gave in a way that cannot be read.
pub fn unread(read: &GetAttributesResponse, tags: &[Tag]) -> Option<Tag> {
    let unread = |tag: &&Tag| read.unread_attributes.iter().any(|item| item.tag == **tag);
    tags.iter().find(unread).copied()
}

/// The attribute that may hold the link to what replaced a key, if it cannot be read: a
/// *Link* whose *Link Type* says another thing does not.
pub fn unread_replacement(read: &GetAttributesResponse) -> Option<Tag> {
    let another = |item: &Ttlv| {
        let Value::Structure(fields) = &item.value else {
            return false;
        };
        let replaced = LinkType::ReplacementObjectLink.value();
        fields.iter().any(|field| {
            field.tag == Tag::LinkType
                && matches!(&field.value, Value::Enumeration(kind) if *kind != replaced)
        })
    };
    read.unread_attributes.iter().find_map(|item| {
        let tag = item.tag.known()?;
        let may = match tag {
            Tag::Link => !another(item),
            tag => tag == Tag::ReplacementObjectLink,
        };
        may.then_some(tag)
    })
}

/// Since when the key with the attributes `read` is in use: the later of two
/// dates. *Re-key* without an *Offset* copies the *Activation Date* of the
/// old key (KMIP 2.1 §6.1.46), so that date alone would leave a key due for
/// ever; and the *Initial Date* alone would count the time before a key
/// could be used. `None` if the server does not say.
pub fn since(read: &GetAttributesResponse) -> Option<i64> {
    if unread(read, &[Tag::ActivationDate]).is_some() {
        return None;
    }
    let made = date(read, Tag::InitialDate)?;
    Some(date(read, Tag::ActivationDate).map_or(made, |active| active.max(made)))
}

pub fn after(date: i64, time: Duration) -> i64 {
    date.saturating_add(i64::try_from(time.as_secs()).unwrap_or(i64::MAX))
}

/// The dates that end the protection a key gives, of those in `read`. The
/// *Protect Stop Date* is nothing to a key that only reads what others
/// protected, as a public key that verifies.
pub fn ends(read: &GetAttributesResponse) -> Vec<(Tag, i64)> {
    let only_reads = CryptographicUsageMask::DECRYPT
        | CryptographicUsageMask::VERIFY
        | CryptographicUsageMask::UNWRAP_KEY
        | CryptographicUsageMask::MAC_VERIFY;
    let protects = !read.attributes.iter().any(|attribute| {
        matches!(attribute, Attribute::CryptographicUsageMask(mask)
            if mask.bits() != 0 && mask.bits() & !only_reads.bits() == 0)
    });
    ENDS.into_iter()
        .filter(|tag| protects || *tag != Tag::ProtectStopDate)
        .filter_map(|tag| date(read, tag).map(|date| (tag, date)))
        .collect()
}

pub const ENDS: [Tag; 2] = [Tag::ProtectStopDate, Tag::DeactivationDate];

/// Whether the key *Re-key* makes of `who`, with the attributes `read`,
/// could protect data, by the dates KMIP says it gets (2.1 §6.1.46 and
/// §6.1.47): those of the old key, moved with an *Offset* as far as its
/// *Activation Date* (but the *Protect Stop Date* of a pair, which only
/// *Re-key* moves).
pub fn lasts(
    read: &GetAttributesResponse,
    pair: bool,
    offset: Option<u32>,
    who: &str,
) -> Result<(), Why> {
    if let Some(tag) = unread(read, &ENDS) {
        return Err(Why::NotKnown(format!(
            "the {} of {who} cannot be read: it is not rotated without knowing that the new key could protect data",
            tag.name()
        )));
    }
    let begins = today().saturating_add(offset.map_or(0, i64::from));
    for (tag, end) in ends(read) {
        let moved = match (offset, date(read, Tag::ActivationDate)) {
            (Some(_), Some(active)) if !(pair && tag == Tag::ProtectStopDate) => {
                end.saturating_sub(active).saturating_add(begins)
            }
            _ => end,
        };
        if moved <= begins {
            return Err(Why::Expired(format!(
                "the {} of {who} is {end} (seconds since 1970), and Re-key gives it to the new key, which could not protect data: make a new key instead",
                tag.name()
            )));
        }
    }
    Ok(())
}

/// Whether the key `who`, with the attributes `read`, has each of `wanted`, which is what
/// `of` `says` (`the recipe "a"` `says`, `the key it replaces` `has`). One of a server
/// that does not say whether a key may leave it is let be.
pub fn same<'a>(
    read: &GetAttributesResponse,
    wanted: impl IntoIterator<Item = &'a Ttlv>,
    (of, says): (&str, &str),
    version: Version,
    who: &str,
) -> Result<(), Why> {
    for item in wanted {
        let tag = item.tag.known().expect("a tag of the specification");
        let found = read
            .attributes
            .iter()
            .find(|attribute| attribute.tag() == tag)
            .and_then(|attribute| attribute.encode(version).ok());
        let Some(found) = found else {
            if keeps(item) && unread(read, &[tag]).is_none() {
                continue;
            }
            return Err(Why::NotKnown(format!(
                "the server does not say the {} of {who}: nothing is done without knowing that it is what {of} {says}",
                tag.name()
            )));
        };
        if found.value != item.value {
            return Err(Why::NotSame(format!(
                "the {} of {who} is {}, and {of} {says} {}",
                tag.name(),
                show(tag, &found.value),
                show(tag, &item.value)
            )));
        }
    }
    Ok(())
}

/// Whether a key has to have `item`, of a recipe, to be what it says ([`same`]).
pub fn is_compared(item: &Ttlv) -> bool {
    [
        Tag::CryptographicAlgorithm,
        Tag::CryptographicLength,
        Tag::CryptographicUsageMask,
    ]
    .iter()
    .any(|tag| item.tag == *tag)
        || keeps(item)
}

/// Whether `item`, of a recipe, says that a key does not leave the server.
pub fn keeps(item: &Ttlv) -> bool {
    matches!(
        (item.tag.known(), &item.value),
        (Some(Tag::Sensitive), Value::Boolean(true))
            | (Some(Tag::Extractable), Value::Boolean(false))
    )
}

/// What has to be read of a key to know whether it can be rotated, besides
/// its mark.
pub const TO_ROTATE: [Tag; 12] = [
    Tag::ObjectType,
    Tag::State,
    Tag::Name,
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::CryptographicUsageMask,
    Tag::Sensitive,
    Tag::Extractable,
    Tag::InitialDate,
    Tag::ActivationDate,
    Tag::ProtectStopDate,
    Tag::DeactivationDate,
];

/// What `attribute` leads to, if it is a link of KMIP 3.0 that is followed here.
pub fn link_to(attribute: &mut Attribute) -> Option<&mut Identifier> {
    match attribute {
        Attribute::PublicKeyLink(to)
        | Attribute::PrivateKeyLink(to)
        | Attribute::CertificateLink(to)
        | Attribute::ReplacementObjectLink(to)
        | Attribute::ReplacedObjectLink(to) => Some(to),
        _ => None,
    }
}

/// The object `id`, which a link of `of` leads to, as a request names it.
///
/// KMIP 3.0 writes every link as a *Reference* (section 4.35), also on a server
/// that names its objects by *Identifiers* and takes nothing else back: the link
/// does not say which. So the object is named as `of` was in the request that
/// read the link, which the server took.
pub fn linked(id: String, of: &Identifier) -> Identifier {
    match of {
        Identifier::Reference(_) => Identifier::Reference(id),
        _ => Identifier::Id(id),
    }
}

/// The public key of the private key `id`, which has `attributes`.
pub fn public_key(id: &Identifier, attributes: &[Attribute]) -> Option<Identifier> {
    let to = attributes.iter().find_map(|attribute| match attribute {
        Attribute::Link(link) if link.link_type == LinkType::PublicKeyLink => {
            Some(&link.linked_object)
        }
        Attribute::PublicKeyLink(to) => Some(to),
        _ => None,
    })?;
    Some(named_by(to, id))
}

/// The private key of the public key `id`, which has `attributes`.
pub fn private_key(id: &Identifier, attributes: &[Attribute]) -> Option<Identifier> {
    let to = attributes.iter().find_map(|attribute| match attribute {
        Attribute::Link(link) if link.link_type == LinkType::PrivateKeyLink => {
            Some(&link.linked_object)
        }
        Attribute::PrivateKeyLink(to) => Some(to),
        _ => None,
    })?;
    Some(named_by(to, id))
}

/// What a link of `of` holds, as a request names it ([`linked`]).
pub fn named_by(to: &Identifier, of: &Identifier) -> Identifier {
    match to {
        Identifier::Id(id) | Identifier::Reference(id) => linked(id.clone(), of),
        other => other.clone(),
    }
}

/// Its names.
pub fn names_in(attributes: &[Attribute]) -> Vec<String> {
    attributes
        .iter()
        .filter_map(|attribute| match attribute {
            Attribute::Name(name) => Some(name.value.clone()),
            _ => None,
        })
        .collect()
}

/// The keys named `name` in the state `wanted`, at most two, each with
/// `also` of its attributes, and whether the server says there are more. A
/// server may ignore what a *Locate* asks for, so each is looked at itself,
/// but for the type (`kind`; `None`: any), which is for the caller.
pub async fn search<A: Asks>(
    client: &mut A,
    name: &str,
    wanted: State,
    kind: Option<ObjectType>,
    also: &[AttributeReference],
) -> Result<(Vec<(Identifier, GetAttributesResponse)>, bool), Stop<A::Failed>> {
    let mut looked_for = vec![
        Attribute::Name(Name::new(name)),
        Attribute::State(wanted.into()),
    ];
    looked_for.extend(kind.map(|kind| Attribute::ObjectType(kind.into())));
    let (found, part) = two(client, &looked_for).await?;
    let more = found.total.is_some_and(|count| count > 1);
    if let Some(why) = part {
        if found.ids.is_empty() {
            return Err(Stop::Why(Why::NotKnown(format!(
                "the server says it found a {} key named {name:?}, and does not say which",
                wanted.name()
            ))));
        }
        if !more {
            return Err(Stop::Why(Why::NotKnown(format!(
                "whether only one {} key is named {name:?}: {why}",
                wanted.name()
            ))));
        }
    }
    let mut keys = Vec::new();
    for id in found.ids.into_iter().take(2) {
        let asked = [Tag::Name.into(), Tag::State.into()];
        let asked =
            asked
                .into_iter()
                .chain(also.iter().cloned())
                .fold(Vec::new(), |mut all, one| {
                    if !all.contains(&one) {
                        all.push(one);
                    }
                    all
                });
        let read = attributes(client, &id, asked).await?;
        if !names_in(&read.attributes).iter().any(|found| found == name)
            || state(&read.attributes) != Some(wanted)
        {
            return Err(Stop::Why(Why::NotKnown(format!(
                "the server found {id} for the {} key named {name:?}, and its attributes do not say so",
                wanted.name()
            ))));
        }
        keys.push((id, read));
    }
    Ok((keys, more))
}

/// The one *Active* key named `name`, and `also` of its attributes.
pub async fn find<A: Asks>(
    client: &mut A,
    name: &str,
    also: &[AttributeReference],
) -> Result<(Identifier, GetAttributesResponse), Stop<A::Failed>> {
    let (mut keys, more) = search(client, name, State::Active, None, also).await?;
    if keys.len() > 1 || more {
        let ids: Vec<String> = keys.iter().map(|(id, _)| id.to_string()).collect();
        return Err(Stop::Why(Why::Several(
            format!(
                "more than one Active key is named {name:?} ({}...): the library does not choose one",
                ids.join(", ")
            ),
            keys.into_iter().map(|(id, _)| id).collect(),
        )));
    }
    if let Some(key) = keys.pop() {
        return Ok(key);
    }
    // Only to say more: a failure here changes nothing.
    let waiting = search(client, name, State::PreActive, None, &[]).await;
    let waiting = waiting.ok().and_then(|(keys, _)| keys.into_iter().next());
    Err(Stop::Why(Why::NotFound(match waiting {
        Some((id, _)) => format!(
            "no Active key is named {name:?}; {id} is, and it is Pre-Active: it was just made and the program has not activated it, or it waits for the Offset of a rotation, or a rotation stopped before activating it"
        ),
        None => format!("no Active key is named {name:?}"),
    })))
}

/// Asks for the key that takes the place of `id`, or for the pair of that private key: the
/// new one, and its public key.
pub async fn re_key<A: Asks>(
    client: &mut A,
    id: &Identifier,
    pair: bool,
    offset: Option<u32>,
) -> Result<(Identifier, Option<Identifier>), A::Failed> {
    let id = Some(id.clone());
    if pair {
        let request = ReKeyKeyPairRequest::default().with(|made| {
            made.private_key_unique_identifier = id;
            made.offset = offset;
        });
        let pair = client.ask_for(&request).await?;
        let public = Some(pair.public_key_unique_identifier);
        return Ok((pair.private_key_unique_identifier, public));
    }
    let request = ReKeyRequest::default().with(|made| {
        made.unique_identifier = id;
        made.offset = offset;
    });
    let key = client.ask_for(&request).await?;
    Ok((key.unique_identifier, None))
}

/// The problem there is if one of the new keys is one of the `old` ones. To finish it would
/// be to write on the key that has the data.
pub fn none_new<'a>(
    new: impl IntoIterator<Item = &'a Identifier>,
    old: impl IntoIterator<Item = &'a Identifier>,
) -> Option<KeyProblem> {
    let old: Vec<String> = old.into_iter().map(Identifier::to_string).collect();
    let mut new = new.into_iter().map(Identifier::to_string);
    let same = new.find(|id| old.contains(id))?;
    Some(KeyProblem {
        kind: KeyProblemKind::NotAsReplaced,
        message: format!(
            "the server said that the new key is {same}, which is the one to replace: there may be no new key"
        ),
    })
}

/// What a new key has to be, besides the same as the old one.
#[derive(Debug, Default)]
pub struct Wanted<'a> {
    /// Its names.
    pub names: &'a [String],
    /// Whether it waits for its *Offset* to be *Active*.
    pub waits: bool,
    /// When it is due to be replaced.
    pub every: Option<Duration>,
    /// What else is read of it.
    pub also: Option<AttributeReference>,
}

/// How a new key was left.
#[derive(Debug)]
pub struct Finished {
    /// Its state.
    pub state: Option<State>,
    /// What was read of it; `None`, it could not be.
    pub read: Option<GetAttributesResponse>,
    /// Whether it is known to be what it has to be.
    pub same: bool,
}

/// Leaves the new key `id`, if it is as `is_same` says, *Active*, unless it waits for its
/// *Offset*; and looks at whether it has the names of the old one, and dates that let it be
/// used.
pub async fn finish<A: Asks>(
    client: &mut A,
    id: &Identifier,
    wanted: &Wanted<'_>,
    is_same: impl Fn(&GetAttributesResponse) -> Result<(), Why>,
    problems: &mut Vec<KeyProblem>,
) -> Finished {
    use KeyProblemKind::{Dates, NameNotMoved, NotActive, NotAsReplaced, Unread};
    let mut problem = |kind, message| problems.push(KeyProblem { kind, message });
    let asked: Vec<AttributeReference> = TO_ROTATE
        .into_iter()
        .map(Into::into)
        .chain(wanted.also.clone())
        .chain(client.to_prove().iter().copied().map(Into::into))
        .collect();
    let mut read = match attributes(client, id, asked.clone()).await {
        Ok(read) => read,
        Err(error) => {
            problem(
                Unread,
                format!("the new key {id} could not be read: {error}"),
            );
            return Finished {
                state: None,
                read: None,
                same: false,
            };
        }
    };
    let has: HashSet<String> = names_in(&read.attributes).into_iter().collect();
    let without: Vec<&String> = wanted
        .names
        .iter()
        .filter(|name| !has.contains(*name))
        .collect();
    if !without.is_empty() {
        match unread(&read, &[Tag::Name]) {
            Some(_) => problem(
                Unread,
                format!("the names of the new key {id} cannot be read: {without:?} may not be its"),
            ),
            None => problem(
                NameNotMoved,
                format!(
                    "the new key {id} is not named {without:?}: another program rotated the old key first, or the server does not move names"
                ),
            ),
        }
    }
    let mut now = state(&read.attributes);
    if let Err(why) = is_same(&read) {
        // It is not put in use.
        match why {
            Why::NotSame(why) => problem(NotAsReplaced, why),
            other => problem(Unread, other.to_string()),
        }
        return Finished {
            state: now,
            read: Some(read),
            same: false,
        };
    }
    let named = !wanted.names.is_empty() && without.is_empty();
    if now == Some(State::PreActive) && !wanted.waits && !client.is_made(&read, named) {
        problem(
            NotActive,
            format!(
                "the new key {id} was not activated: the connection was lost after the Re-key, and on the next one {id} does not say that it took the place of the old key, nor has its names"
            ),
        );
    } else if now == Some(State::PreActive) && !wanted.waits {
        let request =
            ActivateRequest::default().with(|made| made.unique_identifier = Some(id.clone()));
        let mut looked = 0;
        // Asked again: it may say it did, and not have done it.
        let activated = loop {
            match client.ask_for(&request).await {
                Ok(_) => break attributes(client, id, [Tag::State.into()]).await,
                Err(error) if A::is_read_again(&error) && looked < LOOKS => looked += 1,
                Err(error) => break Err(error),
            }
            // Another connection may be to another server, whose `id` is another key.
            let again = match attributes(client, id, asked.clone()).await {
                Ok(again) => again,
                Err(error) => break Err(error),
            };
            let of_whom = |read: &GetAttributesResponse| {
                let names: HashSet<String> = names_in(&read.attributes).into_iter().collect();
                (date(read, Tag::InitialDate), names)
            };
            let why = match is_same(&again) {
                Err(why) => why.to_string(),
                Ok(()) if of_whom(&again) != of_whom(&read) => {
                    "its Initial Date or its names are others".into()
                }
                // Another program did it meanwhile.
                Ok(()) if state(&again.attributes) == Some(State::Active) => break Ok(again),
                Ok(()) => {
                    read = again;
                    continue;
                }
            };
            problem(
                NotActive,
                format!(
                    "the new key {id} was not activated: the connection was lost, and on the next one {id} is not the key that was made: {why}"
                ),
            );
            return Finished {
                state: now,
                read: Some(read),
                same: true,
            };
        };
        match activated.map(|read| state(&read.attributes)) {
            Ok(read) => {
                now = read;
                if now != Some(State::Active) {
                    let found = now.map_or("not said", State::name);
                    problem(
                        NotActive,
                        format!(
                            "the server said it activated the new key {id}, and its state is {found}"
                        ),
                    );
                }
            }
            Err(error) => problem(
                NotActive,
                format!("the new key {id} could not be activated: {error}"),
            ),
        }
    } else if now != Some(State::Active) && !(wanted.waits && now == Some(State::PreActive)) {
        match now {
            Some(now) => problem(
                NotActive,
                format!(
                    "the new key {id} is not Active: its state is {}",
                    now.name()
                ),
            ),
            None => problem(
                Unread,
                format!("the server does not say the state of the new key {id}"),
            ),
        }
    }
    if let Some(tag) = unread(&read, &ENDS) {
        problem(
            Unread,
            format!("the {} of the new key {id} cannot be read", tag.name()),
        );
    }
    let begins = date(&read, Tag::ActivationDate).map_or_else(today, |date| date.max(today()));
    let next = wanted.every.zip(since(&read));
    let next = next.map(|(every, since)| after(since, every));
    for (tag, end) in ends(&read) {
        if end <= begins {
            problem(
                Dates,
                format!(
                    "the new key {id} cannot protect data: its {} is {end} (seconds since 1970)",
                    tag.name()
                ),
            );
        } else if next.is_some_and(|next| end < next) {
            problem(
                Dates,
                format!(
                    "the new key {id} stops protecting data before it is due to rotate: its {} is {end} (seconds since 1970)",
                    tag.name()
                ),
            );
        }
    }
    Finished {
        state: now,
        read: Some(read),
        same: true,
    }
}

/// The state the server left the replaced key `id` in. It must not have the names `taken`
/// from it.
pub async fn left<A: Asks>(
    client: &mut A,
    id: &Identifier,
    taken: &[String],
    problems: &mut Vec<KeyProblem>,
) -> Option<State> {
    let asked = [Tag::State.into(), Tag::Name.into()];
    let read = attributes(client, id, asked).await;
    if let Ok(read) = &read {
        let mut has = names_in(&read.attributes);
        let its: HashSet<&String> = taken.iter().collect();
        has.retain(|name| its.contains(name));
        if !has.is_empty() {
            problems.push(KeyProblem {
                kind: KeyProblemKind::NameNotMoved,
                message: format!(
                    "the replaced key {id} is still named {has:?}: the server did not take the name from it"
                ),
            });
        } else if !taken.is_empty() && unread(read, &[Tag::Name]).is_some() {
            problems.push(KeyProblem {
                kind: KeyProblemKind::Unread,
                message: format!(
                    "the names of the replaced key {id} cannot be read: it may still be named {taken:?}"
                ),
            });
        }
    }
    let found = read.as_ref().ok().and_then(|read| state(&read.attributes));
    let (kind, message) = match (read, found) {
        (Err(error), _) => (
            KeyProblemKind::Unread,
            format!("the state of the replaced key {id} could not be read: {error}"),
        ),
        (Ok(_), None) => (
            KeyProblemKind::Unread,
            format!("the server does not say the state of the replaced key {id}"),
        ),
        _ => return found,
    };
    problems.push(KeyProblem { kind, message });
    found
}
