//! Another key in place of one that is not what its recipe says now
//! (decision 0040). *Re-key* does not change the algorithm of a key, so a
//! new one is made beside it, linked to it as a *Re-key* links them, and
//! only then given its name. Nothing here destroys, revokes or deactivates
//! a key; and once there is a new key, no later failure hides its
//! identifier.

use std::collections::HashSet;
use std::fmt;

use kmipkit::client::Verdict;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Link, Name};
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::protocol::operations::{
    ActivateRequest, AddAttributeRequest, CreateKeyPairRequest, CreateRequest,
    DeleteAttributeRequest, GetAttributesResponse, ModifyAttributeRequest, Payload,
};
use kmipkit::spec::{Enumeration, LinkType, ObjectType, Operation, State, Tag};
use kmipkit::{Client, Error, Version};

use crate::migration_plan::{COUNTED, is_counted, not_tried, tried, why_not_tried};
use crate::names::one_line;
use crate::rotation::{
    AnyClient, Failed, LOOKS, On, Wanted, another_now, as_recipe, ends, find, is_compared, is_pair,
    kind_of, left, linked, marked, names_in, now, on_one_line, private_key, public_key, search_all,
    state, to_compare, today, unread, which,
};
use crate::{
    Created, Guard, KeyError, KeyRequest, LOG_TARGET, MigrateOptions, PUBLIC_SUFFIX, Recipe,
    Rotated, RotationProblem, RotationProblemKind,
};

/// What is added to the name of a key to name the one a
/// [`Guard::migrate`] makes, until it has the name itself: names are unique
/// on a server, and the old key is in use until then. It is also how a
/// migration that stopped is found.
pub const MIGRATING_SUFFIX: &str = "-migrating";

/// The objects `read` is linked to as `kind` says: *Link* up to KMIP 2.1, an
/// attribute of its own in 3.0.
pub(crate) fn links(read: &GetAttributesResponse, kind: LinkType) -> Vec<String> {
    read.attributes
        .iter()
        .filter_map(|attribute| match attribute {
            Attribute::Link(link) if link.link_type == kind => Some(link.linked_object.to_string()),
            Attribute::ReplacementObjectLink(id) if kind == LinkType::ReplacementObjectLink => {
                Some(id.to_string())
            }
            Attribute::ReplacedObjectLink(id) if kind == LinkType::ReplacedObjectLink => {
                Some(id.to_string())
            }
            Attribute::CertificateLink(id) if kind == LinkType::CertificateLink => {
                Some(id.to_string())
            }
            _ => None,
        })
        .collect()
}

/// The link `kind` to `to`, as `version` writes it.
pub(crate) fn link(kind: LinkType, to: &Identifier, version: Version) -> Attribute {
    if version < Version::V3_0 {
        Attribute::Link(Link::new(kind, to.clone()))
    } else {
        // KMIP 3.0 writes a link as a Reference, not as the Identifier that
        // names the object in a request.
        let to = match to {
            Identifier::Id(id) => Identifier::Reference(id.clone()),
            other => other.clone(),
        };
        match kind {
            LinkType::ReplacementObjectLink => Attribute::ReplacementObjectLink(to),
            _ => Attribute::ReplacedObjectLink(to),
        }
    }
}

fn name_of(name: &str) -> Attribute {
    Attribute::Name(Name::new(name))
}

/// A key, the one that replaces it, and the name that has to move. Of a
/// pair there are two.
pub(crate) struct Half {
    pub(crate) kind: ObjectType,
    pub(crate) old: Identifier,
    pub(crate) new: Identifier,
    pub(crate) name: String,
    /// The name of the new key until then.
    pub(crate) waiting: String,
}

/// What [`Half::ready`] read last.
pub(crate) struct Ready {
    /// Whether the old key has the name.
    pub(crate) old_has: bool,
    /// The other names of the old key.
    pub(crate) others: Vec<String>,
    /// The names of the new key.
    pub(crate) names: Vec<String>,
    pub(crate) old_state: Option<State>,
    pub(crate) new_state: Option<State>,
    /// The attributes of the new key.
    pub(crate) new: Vec<Attribute>,
}

/// Why something stops, for [`Rotated::problems`].
type Stopped = (RotationProblemKind, String);

/// The keys of a migration that did not end, and that [`Guard::migrate`] does not
/// go on with or, of [`Guard::key_or_create`], has to end first: of a pair, the
/// private keys.
/// Its text, the one of [`KeyError::Unfinished`], says what can be done.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Unfinished {
    /// The *Active* key with the name; `None` if none has it.
    pub named: Option<Identifier>,
    /// The keys the new ones replace, as their links say, and the one in use,
    /// if there is one: **the data is under them, and they are not to be
    /// destroyed**. Empty if they are not known.
    pub replaced: Vec<Identifier>,
    /// The new keys: those that wait for the name ([`MIGRATING_SUFFIX`]), and
    /// those the key in use says replace it.
    pub waiting: Vec<Identifier>,
    /// What was found, and what to do, in words.
    pub message: String,
}

impl Unfinished {
    pub(crate) fn new(
        why: &str,
        name: &str,
        named: Option<Identifier>,
        replaced: Vec<Identifier>,
        waiting: Vec<Identifier>,
    ) -> Unfinished {
        let list = |ids: &[Identifier]| match ids {
            [] => "none known".to_string(),
            ids => ids
                .iter()
                .map(Identifier::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        };
        let data = match &replaced[..] {
            [] => "Which key has the data is not known: destroy none until it is.".to_string(),
            ids => format!("The data is under {}: never destroy it.", list(ids)),
        };
        let back = match (&named, &replaced[..]) {
            (None, [old]) => format!(", give the name back to {old}"),
            _ => String::new(),
        };
        let message = one_line(&format!(
            "{why}. The key named {name:?}: {}. The old key: {}. The new key: {}. Another program is migrating it, or one stopped. {data} If no program is at it, and nothing was encrypted or signed with the new key, take the new key and the links to it away{back}, and migrate again",
            list(named.as_slice()),
            list(&replaced),
            list(&waiting),
        ));
        Unfinished {
            named,
            replaced,
            waiting,
            message,
        }
    }
}

impl fmt::Display for Unfinished {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// Each of `ids` once, in their order.
fn once(ids: impl IntoIterator<Item = Identifier>) -> Vec<Identifier> {
    let mut known = HashSet::new();
    ids.into_iter()
        .filter(|id| known.insert(id.to_string()))
        .collect()
}

/// A key, or the two of a pair, and what was read of each.
pub(crate) struct Whole {
    pub(crate) keys: Created,
    pub(crate) read: GetAttributesResponse,
    pub(crate) public_read: Option<GetAttributesResponse>,
}

/// A key whose migration is to be done, and the new one if an earlier call
/// made it.
pub(crate) struct ToMigrate {
    pub(crate) old: Whole,
    pub(crate) new: Option<Whole>,
}

/// Why the pair `old` and `new` is not a key and its replacement, if it is
/// not.
fn not_linked(
    old: (&Identifier, &GetAttributesResponse),
    new: (&Identifier, &GetAttributesResponse),
) -> Option<String> {
    wrongly_linked(old, new, false)
}

/// [`not_linked`], or, with `yet`, why it never will be: the links that are not
/// there can still be written.
fn wrongly_linked(
    old: (&Identifier, &GetAttributesResponse),
    new: (&Identifier, &GetAttributesResponse),
    yet: bool,
) -> Option<String> {
    let wrong = |from: (&Identifier, &GetAttributesResponse), kind, to: &Identifier| {
        let has = links(from.1, kind);
        (has != [to.to_string()] && !(yet && has.is_empty())).then(|| {
            format!(
                "the {} of {} has to be {to}, and is {has:?}",
                kind.name(),
                from.0
            )
        })
    };
    wrong(old, LinkType::ReplacementObjectLink, new.0)
        .or_else(|| wrong(new, LinkType::ReplacedObjectLink, old.0))
        .or_else(|| superseded(new))
}

/// Why a new key is not the last of its line, if it is not.
fn superseded((id, read): (&Identifier, &GetAttributesResponse)) -> Option<String> {
    let by = links(read, LinkType::ReplacementObjectLink);
    (!by.is_empty()).then(|| format!("{id} says that {by:?} replaces it already"))
}

fn aside_suffix(old: &Identifier) -> String {
    format!("-replaced-{old}")
}

/// Whether `name` is what `old` was left with when one of its names was taken
/// ([`Half::aside`]).
pub(crate) fn is_aside(name: &str, old: &Identifier) -> bool {
    name.ends_with(&aside_suffix(old))
}

impl Half {
    fn who(&self) -> String {
        format!("the new key {}", self.new)
    }

    /// Which key has the name now, in words.
    async fn who_has_it(&self, client: &mut AnyClient<'_>) -> String {
        let (old, new, name) = (&self.old, &self.new, &self.name);
        let of_new = names_of(client, new).await;
        let of_old = names_of(client, old).await;
        match (of_new, of_old) {
            (Ok(names), _) if names.contains(name) => {
                format!("the new key {new} is named {name:?}")
            }
            (_, Ok(names)) if names.contains(name) => {
                format!("the old key {old} is named {name:?}")
            }
            (Ok(_), Ok(_)) => format!("neither {old} nor {new} is named {name:?}"),
            _ => format!("whether {old} or {new} is named {name:?} is not known"),
        }
    }

    /// Links both keys and leaves the new one *Active*, then reads both
    /// again: a server may accept a request and do nothing. The name has not
    /// moved yet, so whatever is not right stops here.
    async fn ready(
        &self,
        guard: &Guard,
        client: &mut AnyClient<'_>,
        recipe: &Recipe,
    ) -> Result<Ready, Stopped> {
        use RotationProblemKind::{Dates, NotActive, NotAsRecipe, NotLinked, Unread};
        let version = client.version();
        if self.old.to_string() == self.new.to_string() {
            return Err((NotAsRecipe, format!("{} is the one to replace", self.who())));
        }
        let (mut written, mut looked) = (false, 0);
        // Which keys they were, when the connection had been lost so many times.
        let mut they_were = None;
        'look: loop {
            let unreadable = |id: &Identifier, why: &dyn fmt::Display| {
                (Unread, format!("the key {id} could not be read: {why}"))
            };
            // Both on one connection, which is the one that what follows goes on.
            client.on = On::First;
            let new = client.attributes(&self.new, to_compare()).await;
            let old = match &new {
                Ok(_) => Some(client.attributes(&self.old, to_compare()).await),
                Err(_) => None,
            };
            let had_begun = client.on == On::This;
            client.on = On::Any;
            if let Some(Err(why)) = &old
                && had_begun
                && why.lost()
                && looked < LOOKS
            {
                looked += 1;
                continue;
            }
            let new = new.map_err(|why| unreadable(&self.new, &why))?;
            let old = old.expect("the new one was read");
            let old = old.map_err(|why| unreadable(&self.old, &why))?;
            // Another connection may be to another server, where they name other keys.
            let they_are = (which(&new), which(&old));
            let before = they_were.replace((looked, they_are.clone()));
            if before.is_some_and(|(then, they)| then < looked && they != they_are) {
                let why = "the connection was lost, and on the next one it is another key";
                return Err(unreadable(&self.new, &why));
            }
            as_recipe(&new, recipe, self.kind, guard.tag(), version, &self.who()).map_err(
                |why| match why {
                    KeyError::NotAsRecipe(why) => (NotAsRecipe, why),
                    other => (Unread, other.to_string()),
                },
            )?;
            for (id, read) in [(&self.new, &new), (&self.old, &old)] {
                let tags = [
                    Tag::Name,
                    Tag::Link,
                    Tag::ReplacementObjectLink,
                    Tag::ReplacedObjectLink,
                    Tag::ProtectStopDate,
                    Tag::DeactivationDate,
                ];
                if let Some(tag) = unread(read, &tags) {
                    return Err(unreadable(id, &tag.name()));
                }
            }
            if let Some((tag, end)) = ends(&new).into_iter().find(|(_, end)| *end <= today()) {
                return Err((
                    Dates,
                    format!(
                        "{} cannot protect data: its {} is {end} (seconds since 1970)",
                        self.who(),
                        tag.name()
                    ),
                ));
            }
            if let Some(why) = superseded((&self.new, &new)) {
                return Err((NotLinked, why));
            }
            let not_linked = not_linked((&self.old, &old), (&self.new, &new));
            let new_state = state(&new.attributes);
            if not_linked.is_none() && new_state == Some(State::Active) {
                let (has, others) = names_in(&old.attributes)
                    .into_iter()
                    .partition::<Vec<_>, _>(|name| *name == self.name);
                return Ok(Ready {
                    old_has: !has.is_empty(),
                    others,
                    names: names_in(&new.attributes),
                    old_state: state(&old.attributes),
                    new_state,
                    new: new.attributes,
                });
            }
            if written {
                // It said it did, and did not; or another program is at it.
                return Err(match not_linked {
                    Some(why) => (NotLinked, why),
                    None => not_active(&self.who(), new_state),
                });
            }
            written = true;
            // The link of the old key last: without it, it is as it was.
            for (from, read, kind, to) in [
                (&self.new, &new, LinkType::ReplacedObjectLink, &self.old),
                (&self.old, &old, LinkType::ReplacementObjectLink, &self.new),
            ] {
                let has = links(read, kind);
                if has == [to.to_string()] {
                    continue;
                }
                if !has.is_empty() {
                    let why = not_linked.unwrap_or_default();
                    return Err((NotLinked, why));
                }
                let request = AddAttributeRequest::new(link(kind, to, version))
                    .with(|made| made.unique_identifier = Some(from.clone()));
                let done = client.send(&request).await;
                if (done.as_ref()).is_err_and(|why| why.looks_again(&mut looked)) {
                    written = false;
                    continue 'look;
                }
                done.map_err(|why| {
                    let kind = kind.name();
                    (
                        NotLinked,
                        format!("the {kind} of {from} could not be written: {why}"),
                    )
                })?;
            }
            match new_state {
                Some(State::Active) => {}
                Some(State::PreActive) => {
                    let request = ActivateRequest::default()
                        .with(|made| made.unique_identifier = Some(self.new.clone()));
                    let done = client.send(&request).await;
                    if (done.as_ref()).is_err_and(|why| why.looks_again(&mut looked)) {
                        written = false;
                        continue 'look;
                    }
                    done.map_err(|why| {
                        let who = self.who();
                        (NotActive, format!("{who} could not be activated: {why}"))
                    })?;
                }
                other => return Err(not_active(&self.who(), other)),
            }
        }
    }

    /// The name the old key is left with where its own cannot be deleted.
    /// Names are unique on a server, so it has the identifier.
    fn aside(&self) -> String {
        format!("{}{}", self.name, aside_suffix(&self.old))
    }

    /// The names of the old key, once it was asked to lose this one, and its
    /// answer if it was a refusal; `None` if it still has it.
    async fn taken_from(
        &self,
        client: &mut AnyClient<'_>,
        refused: Option<&Failed>,
    ) -> Result<Option<Vec<String>>, String> {
        let (old, new, name) = (&self.old, &self.new, &self.name);
        let unknown = |why: &dyn fmt::Display| {
            format!(
                "whether the name {name:?} was taken from {old} for {new} is not known ({why}): call it again"
            )
        };
        if let Some(why) = refused.filter(|why| why.lost()) {
            return Err(unknown(why));
        }
        let names = names_of(client, old).await.map_err(|why| unknown(&why))?;
        match refused {
            _ if names.contains(name) => Ok(None),
            None => Ok(Some(names)),
            Some(why) => Err(format!(
                "another program took the name {name:?} from {old} before it could be given to {new} ({why}): call it again"
            )),
        }
    }

    /// Takes the name from the old key: its names afterwards. Only the one
    /// who takes it goes on: each request names the value it expects, and the
    /// server refuses it to whoever asks second.
    async fn take(&self, client: &mut AnyClient<'_>) -> Result<Vec<String>, String> {
        let (old, new, name) = (&self.old, &self.new, &self.name);
        let request = DeleteAttributeRequest::default().with(|made| {
            made.unique_identifier = Some(old.clone());
            made.current_attribute = Some(name_of(name));
        });
        let refused = client.send(&request).await.err();
        if let Some(names) = self.taken_from(client, refused.as_ref()).await? {
            return Ok(names);
        }
        // INTEROP
        // Date:     2026-12-15
        // Server:   Utimaco ESKM 8.54.9
        // Change:   if Delete Attribute leaves the name, Modify Attribute
        //           changes it to another.
        // Reason:   it answers Item Not Found to a Delete Attribute with the
        //           Current Attribute of a Name the object has: no migration
        //           could end.
        // Standard: KMIP 2.1, Delete Attribute: the Current Attribute
        //           "Specifies the attribute associated with the object to be
        //           deleted". Both requests are standard.
        // Tested:   `a_server_that_does_not_delete_a_name_changes_it`, on the
        //           fake server: the migration was not run on this one.
        let modified = rename(client, old, name, &self.aside()).await.err();
        match self.taken_from(client, modified.as_ref()).await? {
            Some(names) => Ok(names),
            None => {
                let said = |why: Option<Failed>| {
                    why.map_or("answered well".to_string(), |why| why.to_string())
                };
                Err(format!(
                    "the name {name:?} could not be taken from {old} for {new}, and {old} still has it: Delete Attribute ({}), Modify Attribute ({})",
                    said(refused),
                    said(modified)
                ))
            }
        }
    }

    /// Takes away the name the new key had until it got its own, if it is still
    /// among its `names`: the next one is made with that name. It is of no harm to
    /// this one, so a server that does not is only told of in the log.
    async fn waits_no_more(&self, client: &mut AnyClient<'_>, names: &[String]) {
        if !names.contains(&self.waiting) {
            return;
        }
        let request = DeleteAttributeRequest::default().with(|made| {
            made.unique_identifier = Some(self.new.clone());
            made.current_attribute = Some(name_of(&self.waiting));
        });
        if let Err(why) = client.send(&request).await {
            let line = one_line(&format!(
                "{} is still named {:?} too: take that name away before the next one is made ({why})",
                self.new, self.waiting
            ));
            log::warn!(target: LOG_TARGET, "{line}");
        }
    }

    /// Takes the name from the old key and gives it to the new one. An error
    /// says which key has it.
    pub(crate) async fn move_name(
        &self,
        client: &mut AnyClient<'_>,
        ready: &Ready,
    ) -> Result<(), String> {
        let (old, new, name) = (&self.old, &self.new, &self.name);
        let old_names = if ready.old_has {
            self.take(client).await?
        } else if ready.names.contains(name) {
            self.waits_no_more(client, &ready.names).await;
            return Ok(());
        } else if taken(client, name).await.map_err(|why| why.to_string())? {
            return Err(format!(
                "neither {old} nor {new} is named {name:?}, and another key is"
            ));
        } else {
            ready.others.clone()
        };
        // Both had it.
        if ready.names.contains(name) {
            self.waits_no_more(client, &ready.names).await;
            return Ok(());
        }
        let given = if ready.names.contains(&self.waiting) {
            rename(client, new, &self.waiting, name).await
        } else {
            add_name(client, new, name).await
        };
        // Looked at whatever it answered: it may do nothing and say it went
        // well, its answer may be what was lost, or another program that
        // goes on with the same migration was first.
        let said = given
            .err()
            .map_or("it answered well".to_string(), |why| why.to_string());
        let names = names_of(client, new).await.map_err(|why| {
            format!(
                "the name {name:?} was taken from {old}, and whether {new} has it is not known ({said}; {why}): call it again"
            )
        })?;
        if names.contains(name) {
            self.waits_no_more(client, &names).await;
            return Ok(());
        }
        // A name nobody has stops every program that asks by it.
        let aside = self.aside();
        let back = if old_names.contains(&aside) {
            rename(client, old, &aside, name).await
        } else {
            add_name(client, old, name).await
        };
        let back = match (back, names_of(client, old).await) {
            (_, Ok(names)) if names.contains(name) => {
                return Err(format!(
                    "the name {name:?} could not be given to {new} ({said}), and was given back to {old}"
                ));
            }
            (Err(why), _) | (Ok(()), Err(why)) => why.to_string(),
            (Ok(()), Ok(_)) => "it answered well".to_string(),
        };
        Err(format!(
            "no key is known to be named {name:?}: it was taken from {old}, could not be given to {new} ({said}), nor back ({back}): call it again"
        ))
    }
}

async fn rename(
    client: &mut AnyClient<'_>,
    id: &Identifier,
    from: &str,
    to: &str,
) -> Result<(), Failed> {
    let request = ModifyAttributeRequest::new(name_of(to)).with(|made| {
        made.unique_identifier = Some(id.clone());
        made.current_attribute = Some(name_of(from));
    });
    client.send(&request).await.map(drop)
}

/// The names of `id`; an error also if one cannot be read.
pub(crate) async fn names_of(
    client: &mut AnyClient<'_>,
    id: &Identifier,
) -> Result<Vec<String>, Failed> {
    let read = client.attributes(id, [Tag::Name.into()]).await?;
    if unread(&read, &[Tag::Name]).is_some() {
        let why = format!("the names of {id} cannot be read");
        return Err(Error::UnexpectedResponse(why).into());
    }
    Ok(names_in(&read.attributes))
}

fn not_active(who: &str, state: Option<State>) -> Stopped {
    match state {
        Some(state) => (
            RotationProblemKind::NotActive,
            format!("{who} is not Active: its state is {}", state.name()),
        ),
        None => (
            RotationProblemKind::Unread,
            format!("the server does not say the state of {who}"),
        ),
    }
}

pub(crate) async fn add_name(
    client: &mut AnyClient<'_>,
    id: &Identifier,
    name: &str,
) -> Result<(), Failed> {
    let request = AddAttributeRequest::new(name_of(name))
        .with(|made| made.unique_identifier = Some(id.clone()));
    client.send(&request).await.map(drop)
}

/// Whether a key that can be used, or will, has the name.
async fn taken(client: &mut AnyClient<'_>, name: &str) -> Result<bool, KeyError> {
    for state in [State::Active, State::PreActive] {
        if !search_all(client, name, state, None, &[]).await?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The two keys of a pair, or the one of another recipe.
fn whole(id: Identifier, read: &GetAttributesResponse, pair: bool) -> Result<Created, KeyError> {
    let public = public_key(&id, &read.attributes).filter(|_| pair);
    if pair && public.is_none() {
        return Err(KeyError::NotKnown(format!(
            "the server does not say which is the public key of {id}: its name could not be moved"
        )));
    }
    Ok(Created {
        unique_identifier: id,
        public_key: public,
    })
}

/// The keys of [`whole`], and the attributes of the public one, which has to
/// be one and lead back to the private one: who replaces a pair writes on
/// both.
async fn whole_both_ways(
    client: &mut AnyClient<'_>,
    id: Identifier,
    read: &GetAttributesResponse,
    pair: bool,
) -> Result<Whole, KeyError> {
    let mut found = Whole {
        keys: whole(id, read, pair)?,
        read: read.clone(),
        public_read: None,
    };
    let Some(public) = &found.keys.public_key else {
        return Ok(found);
    };
    let private = &found.keys.unique_identifier;
    let read = client.attributes(public, to_compare()).await?;
    let is_public = read.attributes.iter().any(|attribute| {
        matches!(attribute, Attribute::ObjectType(found) if *found == ObjectType::PublicKey)
    });
    let back = private_key(public, &read.attributes);
    if !is_public || back.as_ref() != Some(private) {
        return Err(KeyError::NotKnown(format!(
            "{private} says that its public key is {public}, and the server does not say that {public} is a public key whose private key is {private}: they are not known to be one pair"
        )));
    }
    found.public_read = Some(read);
    Ok(found)
}

/// Fails if this version of KMIP cannot write what a key is compared with, as the
/// algorithm of its recipe: no key would be as it says, and none could be made. Said
/// before the server is asked for anything. What else it cannot write is said when a key
/// has to be made.
pub(crate) fn can_be_written(recipe: &Recipe, version: Version) -> Result<(), KeyError> {
    let own = [
        recipe.private_key_attributes(),
        recipe.public_key_attributes(),
    ];
    let all = recipe.attributes().iter().chain(own.into_iter().flatten());
    for item in all.filter(|item| is_compared(item)) {
        let item = crate::attribute(item, version)?;
        item.encode(version).map_err(Error::InvalidRequest)?;
    }
    Ok(())
}

fn encoded(request: &KeyRequest, version: Version) -> Result<RequestBatchItem, KeyError> {
    let (operation, payload) = match request {
        KeyRequest::Object(request) => (Operation::Create, request.encode(version)),
        KeyRequest::Pair(request) => (Operation::CreateKeyPair, request.encode(version)),
    };
    let payload = payload.map_err(Error::InvalidRequest)?;
    Ok(RequestBatchItem::new(operation, payload))
}

/// What a server did not take as a name of a key to make: the request of
/// [`Guard::key_request`], with the names of [`MIGRATING_SUFFIX`].
fn waiting(mut request: KeyRequest, name: &str) -> KeyRequest {
    let temporary = format!("{name}{MIGRATING_SUFFIX}");
    let lists = match &mut request {
        KeyRequest::Object(request) => [Some(&mut request.attributes), None],
        KeyRequest::Pair(request) => [
            request.private_key_attributes.as_mut(),
            request.public_key_attributes.as_mut(),
        ],
    };
    for attribute in lists.into_iter().flatten().flatten() {
        if let Attribute::Name(found) = attribute {
            if found.value == name {
                found.value = temporary.clone();
            } else if found.value == format!("{name}{PUBLIC_SUFFIX}") {
                found.value = format!("{temporary}{PUBLIC_SUFFIX}");
            }
        }
    }
    request
}

impl Guard {
    /// Replaces the key in use named `name` with a new one, made by the
    /// recipe `recipe` as it is now, if it is not what that recipe says:
    /// another algorithm, length or usage mask, of either key of a pair, or one
    /// that may leave the server where the recipe says *Sensitive* or not
    /// *Extractable*. `None` if it is: there is
    /// nothing to do, and [`rotate`](Guard::rotate) is what gives it new
    /// material. A key pair is named by its private key, and both its keys
    /// are replaced.
    ///
    /// The new key is made with the name and [`MIGRATING_SUFFIX`], linked to
    /// the old one both ways (*Replacement Object Link*, *Replaced Object
    /// Link*), activated and read again; only if it is as it should be does
    /// the name move to it. That takes two requests, and between them no key
    /// has the name: [`key`](Guard::key) says there is none, and a program
    /// tries again. The old key is left as it is, *Active* and without the
    /// name: what it encrypted needs it
    /// ([`reencrypt`](Guard::reencrypt)), and nothing here revokes or
    /// destroys it.
    ///
    /// The rules are asked about the final name before the key is made, and by
    /// the client's hook about the one it is made with: a rule that warns may
    /// be reported for each.
    ///
    /// Fails before anything changes as [`rotate`](Guard::rotate) does; if
    /// the key is of another type than the recipe makes, or of another
    /// recipe in force; and with [`KeyError::Unfinished`] if there are keys
    /// of an earlier migration that are not proved to belong together, or
    /// that the recipe, changed since, no longer makes. An earlier migration
    /// is gone on with only if the rules would let the key be made now with
    /// its final name. Of a pair, each key has to lead to the other. Once
    /// the new key is made it does not fail: what goes wrong is in
    /// [`Rotated::problems`]. **Look at them**: if one is
    /// [`NameNotMoved`](RotationProblemKind::NameNotMoved), the migration
    /// stopped. Call it again: it goes on with the same key if both are
    /// linked to each other and the new one is what the recipe says,
    /// instead of making a third.
    ///
    /// A new pair of Ed25519, Ed448, ML-DSA or SLH-DSA is **tried before it gets the
    /// name** (from 2.0.0 on): it signs a text of the library's own, and the server has
    /// to say that the signature is valid, and that it is not of another text. If not,
    /// the migration stops with [`NotTried`](RotationProblemKind::NotTried) or
    /// [`WrongAnswer`](RotationProblemKind::WrongAnswer). So the program needs to be
    /// allowed to *Sign* and *Signature Verify*: one that is not turns it off
    /// ([`migrate_with`](Guard::migrate_with)). A pair whose uses are counted (*Usage
    /// Limits*) is not tried, nor one that an earlier call began to give the name to: a line
    /// of the log says why a pair was not.
    ///
    /// An algorithm that this version of KMIP cannot write, as ML-DSA in KMIP 2.1, is
    /// refused before anything is sent.
    /// [`plan_migration`](Guard::plan_migration) says what this would do.
    ///
    /// If the connection is lost while the key is being made, the server
    /// may have made it: the next call finds it and says so.
    pub fn migrate(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
    ) -> Result<Option<Rotated>, KeyError> {
        self.migrate_with(client, recipe, name, MigrateOptions::default())
    }

    /// [`migrate`](Guard::migrate) with its options: without the
    /// [trial](MigrateOptions::trial), for a program that may not sign. From 2.0.0 on.
    pub fn migrate_with(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
        options: MigrateOptions,
    ) -> Result<Option<Rotated>, KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(self.migrated(client, recipe, name, options, None));
        client.ended(ended)
    }

    /// For the program `kmipkit`: [`migrate_with`](Guard::migrate_with), if the key named
    /// `name`, or its public key, or the new one that waits for the name, is still the one that
    /// was listed, `id`. It is looked at just before anything changes.
    #[doc(hidden)]
    pub fn migrate_listed(
        &self,
        client: &mut Client,
        recipe: &str,
        (name, id): (&str, &str),
        options: MigrateOptions,
    ) -> Result<Option<Rotated>, KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(self.migrated(client, recipe, name, options, Some(id)));
        client.ended(ended)
    }

    /// [`migrate`](Guard::migrate), with the asynchronous client. A future
    /// dropped before it ends leaves the migration where it was, and, if that
    /// is between the two requests that move the name, **no key with the
    /// name**: call it again, and do not put it under a timeout that nobody
    /// looks at.
    #[cfg(feature = "tokio")]
    pub async fn migrate_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
    ) -> Result<Option<Rotated>, KeyError> {
        self.migrate_with_async(client, recipe, name, MigrateOptions::default())
            .await
    }

    /// [`migrate_with`](Guard::migrate_with), with the asynchronous client, as
    /// [`migrate_async`](Guard::migrate_async). From 2.0.0 on.
    #[cfg(feature = "tokio")]
    pub async fn migrate_with_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
        options: MigrateOptions,
    ) -> Result<Option<Rotated>, KeyError> {
        let client = &mut AnyClient::of_async(client);
        let ended = self.migrated(client, recipe, name, options, None).await;
        client.ended(ended)
    }

    pub(crate) async fn migrated(
        &self,
        client: &mut AnyClient<'_>,
        recipe_name: &str,
        name: &str,
        options: MigrateOptions,
        listed: Option<&str>,
    ) -> Result<Option<Rotated>, KeyError> {
        let (recipe, _) = self.recipe(recipe_name)?;
        can_be_written(&recipe, client.version())?;
        let found = self.to_migrate(client, &recipe, name).await?;
        if let Some(listed) = listed {
            let keys = match &found {
                Some(found) => {
                    let both = std::iter::once(&found.old).chain(&found.new);
                    both.map(|whole| whole.keys.clone()).collect()
                }
                None => {
                    let (id, read) = find(client, name, &to_compare()).await?;
                    vec![Created {
                        public_key: public_key(&id, &read.attributes),
                        unique_identifier: id,
                    }]
                }
            };
            let mut ids = (keys.iter())
                .flat_map(|key| std::iter::once(&key.unique_identifier).chain(&key.public_key));
            if !ids.any(|id| id.to_string() == listed) {
                let now = keys[0].unique_identifier.to_string();
                return Err(another_now(name, &now, listed));
            }
        }
        let Some(ToMigrate { old, new }) = found else {
            return Ok(None);
        };
        // Of the policies in force now, as what `next_key` makes.
        let (_, mark) = self.recipe(recipe_name)?;
        let new = match new {
            Some(new) => new.keys,
            None => {
                let new = match self.next_key(&recipe, name, client.version())? {
                    KeyRequest::Object(request) => Created::object(client.send(&request).await?),
                    KeyRequest::Pair(request) => Created::pair(client.send(&request).await?),
                };
                self.tell_new_key(name, &new);
                new
            }
        };
        // From here on nothing returns early.
        let wanted = Wanted {
            recipe: &recipe,
            mark,
            waits: false,
            every: recipe.rotate_every(),
        };
        let mut rotated = self
            .replace_with(client, name, old.keys, new, &wanted, options)
            .await;
        on_one_line(&mut rotated.problems);
        Ok(Some(rotated))
    }

    /// The request that makes the new key. The rules are asked about the key
    /// as it will be, with its name, since one may be about that name only.
    pub(crate) fn next_key(
        &self,
        recipe: &Recipe,
        name: &str,
        version: Version,
    ) -> Result<KeyRequest, KeyError> {
        let request = self.key_request(recipe.name(), name, version)?;
        // The policies may have changed while the server was asked.
        if self.recipe(recipe.name())?.0 != *recipe {
            return Err(KeyError::Client(Error::Refused(format!(
                "the recipe {:?} changed while the migration of {name:?} began: migrate again",
                recipe.name()
            ))));
        }
        Ok(waiting(self.judged(request, version)?, name))
    }

    /// `request` as the policies let it be sent, or why they do not. Nothing is
    /// sent.
    pub(crate) fn judged(
        &self,
        request: KeyRequest,
        version: Version,
    ) -> Result<KeyRequest, KeyError> {
        let item = encoded(&request, version)?;
        Ok(
            match self.decide(&RequestMessage::new(version, vec![item])) {
                Verdict::Refuse(why) => return Err(Error::Refused(why).into()),
                Verdict::Fill(filled) => {
                    let payload = &filled.batch_items[0].payload;
                    match request {
                        KeyRequest::Object(_) => {
                            CreateRequest::decode(payload, version).map(KeyRequest::Object)
                        }
                        KeyRequest::Pair(_) => {
                            CreateKeyPairRequest::decode(payload, version).map(KeyRequest::Pair)
                        }
                    }
                    .map_err(Error::InvalidRequest)?
                }
                _ => request,
            },
        )
    }

    /// The key named `name`, if it is not what `recipe` says, and the one an
    /// earlier call made for it, if both are proved to belong together.
    pub(crate) async fn to_migrate(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &Recipe,
        name: &str,
    ) -> Result<Option<ToMigrate>, KeyError> {
        let pair = is_pair(recipe, "which has no key to replace it with")?;
        let (kind, place, version) = (kind_of(recipe), self.tag(), client.version());
        let compared = |read: &GetAttributesResponse, who: &str| {
            as_recipe(read, recipe, kind, place, version, who)
        };
        // What a new recipe cannot make of the key.
        let another = |read: &GetAttributesResponse, kind: ObjectType, why: String| {
            let other_kind = read.attributes.iter().any(
                |attribute| matches!(attribute, Attribute::ObjectType(found) if *found != kind),
            );
            let of_another = marked(read, place)
                .is_some_and(|other| other != recipe.name() && self.recipe(&other).is_ok());
            match other_kind || of_another {
                true => Err(KeyError::NotAsRecipe(format!(
                    "{why}: it is another key, not an older one of this recipe"
                ))),
                false => Ok(()),
            }
        };
        let wanted = to_compare();
        let mut as_it_is = false;
        let (old, none) = match find(client, name, &wanted).await {
            Ok((id, read)) => {
                let who = format!("{id}, named {name:?},");
                as_it_is = match compared(&read, &who) {
                    Ok(()) => true,
                    Err(KeyError::NotAsRecipe(why)) => another(&read, kind, why).map(|()| false)?,
                    Err(other) => return Err(other),
                };
                // Both keys are replaced, so both are looked at. A pair that
                // has to be replaced and whose public key is not known is told
                // of below, with what waits for its name.
                let public = match as_it_is {
                    true => whole(id.clone(), &read, pair)?.public_key,
                    false => public_key(&id, &read.attributes).filter(|_| pair),
                };
                if let Some(public) = public {
                    let read = client.attributes(&public, wanted.clone()).await?;
                    let who = format!("{public}, the public key of {who}");
                    let kind = ObjectType::PublicKey;
                    match as_recipe(&read, recipe, kind, place, version, &who) {
                        Ok(()) if as_it_is => self.whole_pair(client, name, &id, &public).await?,
                        Ok(()) => {}
                        Err(KeyError::NotAsRecipe(why)) => {
                            another(&read, kind, why)?;
                            as_it_is = false;
                        }
                        Err(other) => return Err(other),
                    }
                }
                (Some((id, read)), None)
            }
            Err(KeyError::NotFound(why)) => (None, Some(why)),
            Err(other) => return Err(other),
        };
        let waiting = format!("{name}{MIGRATING_SUFFIX}");
        let mut made = Vec::new();
        for state in [State::Active, State::PreActive] {
            made.extend(search_all(client, &waiting, state, None, &wanted).await?);
        }
        // The key in use may have both names, if the server added the one and
        // kept the other: nobody waits then.
        made.retain(|(id, _)| old.as_ref().is_none_or(|(old, _)| old != id));
        let unfinished = |why: String| {
            let named = old.as_ref().map(|(id, _)| id.clone());
            let led_to = |(id, read): &(Identifier, GetAttributesResponse), kind| {
                let to = links(read, kind).into_iter();
                to.map(|to| linked(to, id)).collect::<Vec<_>>()
            };
            let replaced = made
                .iter()
                .flat_map(|new| led_to(new, LinkType::ReplacedObjectLink));
            let by = old
                .iter()
                .flat_map(|old| led_to(old, LinkType::ReplacementObjectLink));
            let waiting = once(made.iter().map(|(id, _)| id.clone()).chain(by));
            let replaced = once(replaced.chain(named.clone()));
            KeyError::Unfinished(Box::new(Unfinished::new(
                &why, name, named, replaced, waiting,
            )))
        };
        if as_it_is {
            return match &made[..] {
                [] => Ok(None),
                _ => Err(unfinished(format!(
                    "the key named {name:?} is what the recipe says, and another waits for its name: the recipe went back before a migration ended. With the recipe the other key was made by, migrating again goes on with it"
                ))),
            };
        }
        let (next, next_read) = match (&made[..], &old) {
            ([], None) => return Err(KeyError::NotFound(none.unwrap_or_default())),
            ([], Some((id, read))) => {
                let replaced_by = links(read, LinkType::ReplacementObjectLink);
                let unknown = [Tag::Link, Tag::ReplacementObjectLink, Tag::Name];
                if let Some(tag) = unread(read, &unknown) {
                    return Err(KeyError::NotKnown(format!(
                        "the {} of {id} cannot be read: whether another key replaces it already is not known",
                        tag.name()
                    )));
                }
                if !replaced_by.is_empty() {
                    return Err(unfinished(format!(
                        "{id} says that {replaced_by:?} replaces it already"
                    )));
                }
                let old = whole_both_ways(client, id.clone(), read, pair).await?;
                if let (Some(public), Some(read)) = (&old.keys.public_key, &old.public_read) {
                    let name = format!("{name}{PUBLIC_SUFFIX}");
                    if !names_in(&read.attributes).contains(&name) {
                        return Err(KeyError::NotFound(format!(
                            "{public}, the public key of {id}, is not named {name:?}, the name the new one would have"
                        )));
                    }
                }
                return Ok(Some(ToMigrate { old, new: None }));
            }
            ([(next, read)], _) => (next.clone(), read),
            _ => {
                return Err(unfinished(
                    "more than one key waits for the name".to_string(),
                ));
            }
        };
        let nobody = old.is_none();
        let (id, read) = match &old {
            Some((id, read)) => (id.clone(), read.clone()),
            // It stopped between taking the name and giving it.
            None => {
                let Some(replaced) = replaced_by_it(&next, next_read) else {
                    return Err(unfinished(format!(
                        "no Active key is named {name:?}, and {next} does not say which it replaces"
                    )));
                };
                match client.attributes(&replaced, wanted.clone()).await {
                    Ok(read) => (replaced, read),
                    Err(why) if why.lost() => return Err(why.into()),
                    Err(why) => {
                        return Err(unfinished(format!(
                            "no Active key is named {name:?}, and {replaced}, which {next} replaces, cannot be read ({why})"
                        )));
                    }
                }
            }
        };
        let proved = compared(next_read, &next.to_string())
            .map_err(|why| why.to_string())
            .and_then(|()| not_linked((&id, &read), (&next, next_read)).map_or(Ok(()), Err));
        if let Err(why) = proved {
            return Err(unfinished(why));
        }
        // Not taken from a key that only waits to be Active.
        if nobody && taken(client, name).await? {
            return Err(KeyError::NotFound(none.unwrap_or_default()));
        }
        let old = whole_both_ways(client, id, &read, pair).await?;
        let new = whole_both_ways(client, next.clone(), next_read, pair).await?;
        // The links of the public keys are written after those of the private ones.
        if let (Some(id), Some(new_public)) = (&new.keys.public_key, &new.public_read) {
            let kind = ObjectType::PublicKey;
            as_recipe(new_public, recipe, kind, place, version, &id.to_string())
                .map_err(|why| unfinished(why.to_string()))?;
            if let (Some(old), Some(read)) = (&old.keys.public_key, &old.public_read)
                && let Some(why) = wrongly_linked((old, read), (id, new_public), true)
            {
                return Err(unfinished(why));
            }
        }
        if nobody {
            // Found by a link, and not by its name: the same is asked of it.
            let public = old.keys.public_key.iter().zip(&old.public_read);
            let public = public.map(|(id, read)| (ObjectType::PublicKey, id, read));
            let private = (kind, &old.keys.unique_identifier, &read);
            for (kind, id, read) in std::iter::once(private).chain(public) {
                match as_recipe(read, recipe, kind, place, version, &id.to_string()) {
                    Err(KeyError::NotAsRecipe(why)) => another(read, kind, why).map_err(|why| {
                        unfinished(format!("{next} says it replaces {id}: {why}"))
                    })?,
                    other => other?,
                }
            }
        }
        // The rules on the name it gets may have changed since it was made.
        self.next_key(recipe, name, version)
            .map_err(|why| unfinished(why.to_string()))?;
        Ok(Some(ToMigrate {
            old,
            new: Some(new),
        }))
    }

    /// Fails if the name of the public key of `private`, the key in use named
    /// `name`, is of the public key of another pair: a migration moved one of
    /// the two names.
    async fn whole_pair(
        &self,
        client: &mut AnyClient<'_>,
        name: &str,
        private: &Identifier,
        public: &Identifier,
    ) -> Result<(), KeyError> {
        let of_public = format!("{name}{PUBLIC_SUFFIX}");
        for state in [State::Active, State::PreActive] {
            let found = search_all(client, &of_public, state, None, &to_compare()).await?;
            let Some((other, read)) = found
                .iter()
                .find(|(id, _)| id.to_string() != public.to_string())
            else {
                continue;
            };
            let why = format!(
                "{private} is named {name:?}, and {other}, which is not its public key, {of_public:?}: the recipe went back before a migration ended. With the recipe the other pair was made by, migrating again goes on with it; if that pair is taken away instead, the name {of_public:?} goes back to {public}"
            );
            let waiting = private_key(other, &read.attributes).into_iter().collect();
            return Err(KeyError::Unfinished(Box::new(Unfinished::new(
                &why,
                name,
                Some(private.clone()),
                vec![private.clone()],
                waiting,
            ))));
        }
        Ok(())
    }

    /// Puts `new` in the place of `old`: first everything that can be done
    /// with the name where it is, for both keys of a pair; then the names,
    /// that of the private key last, since by it a migration is found again.
    async fn replace_with(
        &self,
        client: &mut AnyClient<'_>,
        name: &str,
        old: Created,
        new: Created,
        wanted: &Wanted<'_>,
        options: MigrateOptions,
    ) -> Rotated {
        let recipe = wanted.recipe;
        let waiting = format!("{name}{MIGRATING_SUFFIX}");
        let mut halves = Vec::new();
        if let (Some(old), Some(new)) = (&old.public_key, &new.public_key) {
            halves.push(Half {
                kind: ObjectType::PublicKey,
                old: old.clone(),
                new: new.clone(),
                name: format!("{name}{PUBLIC_SUFFIX}"),
                waiting: format!("{waiting}{PUBLIC_SUFFIX}"),
            });
        }
        halves.push(Half {
            kind: kind_of(recipe),
            old: old.unique_identifier.clone(),
            new: new.unique_identifier.clone(),
            name: name.to_string(),
            waiting,
        });
        let mut rotated = Rotated {
            created: new,
            state: None,
            public_state: None,
            replaced: old,
            replaced_state: None,
            replaced_public_state: None,
            problems: Vec::new(),
        };
        let mut ready = Vec::new();
        // The private key first: it is by its links that a migration that
        // stopped is known to be one.
        for half in halves.iter().rev() {
            match half.ready(self, client, recipe).await {
                Ok(read) => {
                    rotated.says(half.kind, read.new_state, read.old_state);
                    ready.push(read);
                }
                Err((kind, message)) => {
                    rotated.problem(kind, message);
                    rotated.problem(
                        RotationProblemKind::NameNotMoved,
                        format!(
                            "the migration stopped, and the name {name:?} did not move to {}",
                            rotated.created.unique_identifier
                        ),
                    );
                    return rotated;
                }
            }
        }
        if options.trial
            && let Err((kind, message)) = try_new(client, &rotated.created, &halves, &ready).await
        {
            rotated.problem(kind, message);
            // Another program may have gone on meanwhile.
            let mut names = Vec::new();
            for half in &halves {
                names.push(half.who_has_it(client).await);
            }
            let names = names.join("; ");
            rotated.problem(
                RotationProblemKind::NameNotMoved,
                format!("the migration stopped before it moved a name: {names}. Migrate again, and it goes on with the same key"),
            );
            return rotated;
        }
        for (half, read) in halves.iter().zip(ready.iter().rev()) {
            if let Err(why) = half.move_name(client, read).await {
                rotated.problem(RotationProblemKind::NameNotMoved, why);
                return rotated;
            }
            let problems = &mut rotated.problems;
            let names = [half.name.clone()];
            let new = self
                .finish(client, &half.new, half.kind, &names, wanted, problems)
                .await;
            let old = left(client, &half.old, false, &names, problems).await;
            rotated.says(half.kind, new, old);
            let mut others = read.others.clone();
            others.retain(|name| *name != half.aside());
            if !others.is_empty() {
                rotated.problem(
                    RotationProblemKind::OtherNames,
                    format!(
                        "the replaced key {} is also named {:?}: those names still lead to it",
                        half.old, others
                    ),
                );
            }
            // A name that is not known to have moved is not left behind.
            let stopped = rotated.problems.iter().any(|problem| {
                matches!(
                    problem.kind,
                    RotationProblemKind::NameNotMoved | RotationProblemKind::Unread
                )
            });
            if stopped && half.name != name {
                rotated.problem(
                    RotationProblemKind::NameNotMoved,
                    format!(
                        "the name {name:?} was not moved after {:?}: migrate again",
                        half.name
                    ),
                );
                return rotated;
            }
        }
        rotated
    }
}

/// [`tried`], if it is a pair that can be, and no name of it moved: to stop then
/// would leave each name on a different pair.
async fn try_new(
    client: &mut AnyClient<'_>,
    new: &Created,
    halves: &[Half],
    ready: &[Ready],
) -> Result<(), Stopped> {
    let (Some(public), [private_read, public_read]) = (&new.public_key, ready) else {
        return Ok(());
    };
    let private = &new.unique_identifier;
    let moved = halves
        .iter()
        .zip(ready.iter().rev())
        .any(|(half, read)| !read.old_has || read.names.contains(&half.name));
    let why = match why_not_tried(&private_read.new, &public_read.new) {
        _ if moved => "a name of the pair had moved already",
        Some(why) => why,
        None => match is_counted(client, private).await {
            Ok(false) => return tried(client, private, public).await,
            Ok(true) => COUNTED,
            Err(why) => return Err(not_tried(private, &why)),
        },
    };
    let line = one_line(&format!(
        "the new key {private} gets its name without a trial: {why}"
    ));
    log::info!(target: LOG_TARGET, "{line}");
    Ok(())
}

impl Rotated {
    fn problem(&mut self, kind: RotationProblemKind, message: String) {
        self.problems.push(RotationProblem { kind, message });
    }

    /// The states of the new and the old key of `kind`.
    fn says(&mut self, kind: ObjectType, new: Option<State>, old: Option<State>) {
        if kind == ObjectType::PublicKey {
            (self.public_state, self.replaced_public_state) = (new, old);
        } else {
            (self.state, self.replaced_state) = (new, old);
        }
    }
}

/// The one key that `id`, which was read, says it replaces.
fn replaced_by_it(id: &Identifier, read: &GetAttributesResponse) -> Option<Identifier> {
    let mut replaced = links(read, LinkType::ReplacedObjectLink);
    match replaced.len() {
        1 => replaced.pop().map(|to| linked(to, id)),
        _ => None,
    }
}
