//! [`Guard::key_or_create`]: the key in use with a name, or a new one if nobody has
//! the name. What it finds is never changed, and what it makes is never taken
//! away: it is told.

use kmipkit::client::{Interrupted, Left};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::operations::{
    ActivateRequest, CreateRequest, GetAttributesResponse, LocateRequest, QueryRequest,
};
use kmipkit::spec::{
    Enumeration, LinkType, ObjectType, Operation, QueryFunction, State, StorageStatusMask, Tag,
};
use kmipkit::ttlv::Value;
use kmipkit::{
    Client, Error, Version,
    pages::{After, Pages},
};

use crate::migration::{MIGRATING_SUFFIX, Unfinished, links};
use crate::rotation::{
    AnyClient, ENDS, Failed, KeyError, as_recipe, ends, is_pair, keeps, linked, names_in, now,
    state, to_compare, today, unread, which,
};
use crate::tag::PolicyTag;
use crate::{Created, Guard, KeyRequest, Recipe, names};

/// How many objects with one name are looked at.
const MOST: usize = 16;

/// How long before now a new key is *Active*, for a server whose clock is behind.
const BEFORE: i64 = 3600;

/// What the server says of a key when it is made, or its maker, and nobody can
/// change (KMIP 2.1 sections 4.34 and 4.44). Of the rest, one that differs may have
/// been changed since.
const FOR_EVER: [Tag; 2] = [Tag::ProtectionStorageMask, Tag::NistKeyType];

/// What [`Guard::key_or_create`] gives. From 2.0.0 on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyInUse {
    /// The key: read by this identifier, *Active* and compared with the recipe.
    pub key: Identifier,
    /// Whether this call made it.
    pub created: bool,
    /// What this call may have made besides, when its *Create* had no answer and
    /// the key of another was found.
    pub left: Vec<Left>,
}

/// Why a step did not go well: a request, or what its answer says.
enum Stop {
    Failed(Operation, Failed),
    Key(KeyError),
}

impl From<KeyError> for Stop {
    fn from(why: KeyError) -> Stop {
        Stop::Key(why)
    }
}

impl From<Stop> for KeyError {
    fn from(stop: Stop) -> KeyError {
        match stop {
            Stop::Failed(_, why) => why.into(),
            Stop::Key(why) => why,
        }
    }
}

/// An object, and what was read of it.
type Read = (Identifier, GetAttributesResponse);

/// What is looked for.
struct Wanted<'a> {
    recipe: &'a Recipe,
    name: &'a str,
    place: PolicyTag,
    version: Version,
    /// Whether the server may have archived objects.
    archives: bool,
}

impl Wanted<'_> {
    /// Whether the key `who` is *Active*, as the recipe says, and can protect data.
    fn is_right(&self, (id, read): &Read) -> Result<(), KeyError> {
        let who = format!("{id}, named {:?},", self.name);
        let kind = ObjectType::SymmetricKey;
        as_recipe(read, self.recipe, kind, self.place, self.version, &who)?;
        // Said by the recipe and not by the server, it may leave the server.
        for item in self.recipe.attributes().iter().filter(|item| keeps(item)) {
            if !read.attributes.iter().any(|its| item.tag == its.tag()) {
                return Err(KeyError::NotKnown(format!(
                    "the server does not say whether {who} is {}, as the recipe {:?} says",
                    match item.tag.known() {
                        Some(Tag::Sensitive) => "Sensitive",
                        _ => "not Extractable",
                    },
                    self.recipe.name()
                )));
            }
        }
        // What nobody can change once the key is made: if the server gives it.
        for item in self.recipe.attributes() {
            let its = (item.tag.known())
                .filter(|tag| FOR_EVER.contains(tag))
                .and_then(|tag| read.attributes.iter().find(|its| its.tag() == tag))
                .and_then(|its| its.encode(self.version).ok());
            let Some(its) = its else { continue };
            let is_so = match (&its.value, &item.value) {
                // Those of the recipe are all that it may be.
                (Value::Integer(its), Value::Integer(may)) => its & !may == 0,
                (its, says) => its == says,
            };
            if !is_so {
                let tag = item.tag.known().expect("one of the two");
                return Err(KeyError::NotAsRecipe(format!(
                    "the {} of {who} is {}, and the recipe {:?} says {}",
                    tag.name(),
                    names::show(tag, &its.value),
                    self.recipe.name(),
                    names::show(tag, &item.value)
                )));
            }
        }
        if let Some(tag) = unread(read, &ENDS) {
            return Err(KeyError::NotKnown(format!(
                "the {} of {who} cannot be read",
                tag.name()
            )));
        }
        for (tag, end) in ends(read) {
            if end <= today() {
                return Err(KeyError::Expired(format!(
                    "the {} of {who} is {end} (seconds since 1970), which passed: it protects no more data. Guard::migrate does not replace it: take its name away, and make another",
                    tag.name()
                )));
            }
        }
        Ok(())
    }

    /// The one of `found` that is the key in use; `None` if there is nothing.
    fn in_use(&self, found: &[Read]) -> Result<Option<Identifier>, KeyError> {
        let its = |(_, read): &Read| state(&read.attributes);
        if let Some((id, _)) = found.iter().find(|one| its(one).is_none()) {
            return Err(KeyError::NotKnown(format!(
                "the server does not say the State of {id}, named {:?}",
                self.name
            )));
        }
        let active: Vec<&Read> = found
            .iter()
            .filter(|one| its(one) == Some(State::Active))
            .collect();
        match (&active[..], found) {
            (_, []) => Ok(None),
            ([one], _) => self.is_right(one).map(|()| Some(one.0.clone())),
            ([], [one]) => Err(KeyError::NotFound(format!(
                "no Active key is named {:?}; {} is, and it is {}: it is not touched, since another may have made it or left it so. If it is Pre-Active and as it has to be, activate it; if not, take its name away",
                self.name,
                one.0,
                its(one).map_or("", |state| state.name())
            ))),
            _ => Err(self.several(found, None)),
        }
    }

    fn several(&self, found: &[Read], made: Option<Left>) -> KeyError {
        let each: Vec<String> = found
            .iter()
            .map(|(id, read)| {
                let state = state(&read.attributes).map_or("state not known", |it| it.name());
                format!("{id} ({state})")
            })
            .collect();
        KeyError::Several {
            message: format!(
                "more than one object is named {:?} ({}): the library does not choose one",
                self.name,
                each.join(", ")
            ),
            ids: found.iter().map(|(id, _)| id.clone()).collect(),
            made: made.map(Box::new),
        }
    }

    /// The identifiers of all that is named `name`: on-line, or archived.
    async fn listed(
        &self,
        client: &mut AnyClient<'_>,
        name: &str,
        archived: bool,
    ) -> Result<Vec<Identifier>, Stop> {
        let not_known = |why: &str| {
            Stop::Key(KeyError::NotKnown(format!(
                "which objects are named {name:?}: {why}"
            )))
        };
        let (mut found, mut offset) = (Pages::default(), None);
        loop {
            let request = LocateRequest::default().with(|made| {
                made.maximum_items = Some(MOST as i32 + 1);
                made.offset_items = offset;
                made.storage_status_mask = archived.then_some(StorageStatusMask::ARCHIVAL_STORAGE);
                made.attributes = vec![Attribute::Name(Name::new(name))];
            });
            let page = client.send(&request).await;
            let page = page.map_err(|why| Stop::Failed(Operation::Locate, why))?;
            let after = found.add(page.unique_identifiers, page.located_items);
            if found.ids.len() > MOST {
                return Err(not_known(
                    "there are more than 16, and no more are looked at. Take the name away from those that are not in use",
                ));
            }
            match after {
                After::Ask(next) => offset = Some(next),
                After::Part(why) => return Err(not_known(&why)),
                After::Whole if found.ids.iter().all(is_one) => return Ok(found.ids),
                After::Whole => return Err(not_known("the server gave what is no identifier")),
            }
        }
    }

    /// What there is on-line named `name`, each read.
    async fn named(&self, client: &mut AnyClient<'_>, name: &str) -> Result<Vec<Read>, Stop> {
        let mut all = Vec::new();
        for id in self.listed(client, name, false).await? {
            let read = self.read(client, &id).await?;
            // The server may not look at what it is asked for.
            if !names_in(&read.attributes).iter().any(|its| its == name) {
                return Err(Stop::Key(KeyError::NotKnown(format!(
                    "the server found {id} for the name {name:?}, and its attributes do not say so"
                ))));
            }
            all.push((id, read));
        }
        Ok(all)
    }

    async fn read(
        &self,
        client: &mut AnyClient<'_>,
        id: &Identifier,
    ) -> Result<GetAttributesResponse, Stop> {
        let wanted = to_compare().into_iter().chain(FOR_EVER.map(Into::into));
        let read = client.attributes(id, wanted).await;
        let read = read.map_err(|why| Stop::Failed(Operation::GetAttributes, why))?;
        match read.unique_identifier.to_string() == id.to_string() {
            true => Ok(read),
            false => Err(Stop::Key(KeyError::NotKnown(format!(
                "the server was asked for {id} and answered about {}",
                read.unique_identifier
            )))),
        }
    }

    /// What is archived with `name`. It is not read: a server answers *Object
    /// Archived*.
    async fn archived(
        &mut self,
        client: &mut AnyClient<'_>,
        name: &str,
    ) -> Result<Vec<Identifier>, Stop> {
        if !self.archives {
            return Ok(Vec::new());
        }
        let why = match self.listed(client, name, true).await {
            Err(Stop::Failed(_, why)) if why.is_refusal() => why,
            listed => return listed,
        };
        // It does not take the mask: one without the operation has none.
        let request = QueryRequest::default()
            .with(|made| made.query_functions = vec![QueryFunction::QueryOperations.into()]);
        match client.send(&request).await {
            Ok(answer)
                if !answer.operations.is_empty()
                    && answer
                        .operations
                        .iter()
                        .all(|one| *one != Operation::Archive) =>
            {
                self.archives = false;
                Ok(Vec::new())
            }
            Err(lost) if lost.lost() => Err(Stop::Failed(Operation::Query, lost)),
            _ => Err(Stop::Key(KeyError::NotKnown(format!(
                "whether an archived object is named {name:?}: the server does not list them ({why})"
            )))),
        }
    }

    /// An error if somebody has the name and is not on-line, or waits for it.
    async fn nobody_waits(&mut self, client: &mut AnyClient<'_>) -> Result<(), Stop> {
        let name = self.name;
        if let Some(id) = self.archived(client, name).await?.first() {
            return Err(Stop::Key(KeyError::NotFound(format!(
                "no Active key is named {name:?}; {id} is, and it is archived: recover it, or take its name away"
            ))));
        }
        let waiting = format!("{name}{MIGRATING_SUFFIX}");
        let made = self.named(client, &waiting).await?;
        let mut ids: Vec<Identifier> = made.iter().map(|(id, _)| id.clone()).collect();
        if ids.is_empty() {
            ids = self.archived(client, &waiting).await?;
        }
        if ids.is_empty() {
            return Ok(());
        }
        let replaced = made.iter().flat_map(|(id, read)| {
            let to = links(read, LinkType::ReplacedObjectLink).into_iter();
            to.map(move |to| linked(to, id))
        });
        let why = format!(
            "no key is named {name:?}, and one waits for the name. If no program is at it, call migrate again, with the same recipe: it goes on from there and ends it. Only if it says that it cannot, do it by hand"
        );
        let unfinished = Unfinished::new(&why, name, None, replaced.collect(), ids);
        Err(Stop::Key(KeyError::Unfinished(Box::new(unfinished))))
    }

    /// Something this call made, or may have.
    fn left(&self, object: Option<Identifier>, sure: bool) -> Left {
        let why = match sure {
            true => {
                "a key made by key_or_create is not taken away: with its name, another program may have it already"
            }
            false => {
                "the Create had no answer: the server may do it later, and whether this key is of that Create is not known"
            }
        };
        let mut left = Left::new(ObjectType::SymmetricKey, why);
        left.object = object;
        left.name = Some(self.name.to_string());
        left.sure = sure;
        left
    }

    /// The key `id`, just made, once it is *Active* and right.
    async fn proved(&self, client: &mut AnyClient<'_>, id: &Identifier) -> Result<(), Stop> {
        let mut read = self.read(client, id).await?;
        let mut looked = 0;
        while state(&read.attributes) == Some(State::PreActive) && self.is_ours(&read) {
            let request =
                ActivateRequest::default().with(|made| made.unique_identifier = Some(id.clone()));
            let activated = client.send(&request).await;
            let again = match &activated {
                Err(why) => why.looks_again(&mut looked),
                Ok(_) => false,
            };
            if !again {
                activated.map_err(|why| Stop::Failed(Operation::Activate, why))?;
                read = self.read(client, id).await?;
                break;
            }
            // Another connection may be to another server, whose `id` is another key.
            let now = self.read(client, id).await?;
            if which(&now) != which(&read) {
                return Err(Stop::Key(KeyError::NotKnown(format!(
                    "{id} was not activated: the connection was lost, and on the next one {id} is not the key that was made: its Initial Date or its names are others"
                ))));
            }
            read = now;
        }
        if !self.is_ours(&read) {
            return Err(Stop::Key(KeyError::NotAsRecipe(format!(
                "{id} is not a symmetric key named {:?}",
                self.name
            ))));
        }
        let made = [(id.clone(), read)];
        self.in_use(&made)?;
        Ok(())
    }

    fn is_ours(&self, read: &GetAttributesResponse) -> bool {
        let kind = |attribute: &Attribute| matches!(attribute, Attribute::ObjectType(kind) if *kind == ObjectType::SymmetricKey);
        names_in(&read.attributes)
            .iter()
            .any(|its| its == self.name)
            && read.attributes.iter().any(kind)
    }
}

/// Whether it names an object, and not what other requests are to name.
fn is_one(id: &Identifier) -> bool {
    matches!(id, Identifier::Id(_) | Identifier::Reference(_))
}

/// The error of a call that stopped, with what is in the server.
fn interrupted(
    client: &AnyClient<'_>,
    stop: Stop,
    during: Operation,
    message: String,
    left: Left,
    may_repeat: bool,
) -> KeyError {
    let (during, value, error) = match stop {
        Stop::Failed(during, why) => (during, why.correlation_value(), client.cause(why)),
        Stop::Key(why) => (during, None, why.into()),
    };
    let mut interrupted = Interrupted::new(during, message, error);
    interrupted.correlation_value = value;
    interrupted.left = vec![left];
    interrupted.may_repeat = may_repeat;
    KeyError::Interrupted(Box::new(interrupted))
}

impl Guard {
    /// The key in use named `name`, or a new one that the recipe `recipe` says
    /// if nobody has the name: for a program that starts and wants its key. The
    /// key was read by its identifier, and it is *Active* and compared with the
    /// recipe as it is now; one that is not so is an error, as in
    /// [`rotate`](Guard::rotate). Unlike [`create_key`](Guard::create_key),
    /// which leaves a key *Pre-Active*, this one gives it *Active*. Symmetric
    /// keys only.
    ///
    /// What is compared with the recipe: the type, the algorithm, the length
    /// and the usage mask; *Sensitive* and *Extractable*, if it says them; a
    /// *Protection Storage Mask* or a *NIST Key Type* that the server gives;
    /// and the recipe that the mark of the key names. Nothing else that the
    /// recipe sets is, as an *Object Group*: the server or somebody may have
    /// changed it since.
    ///
    /// **It never destroys, renames nor activates what another made**, and what it
    /// made stays. Nothing is made if an archived object has the name, or if a
    /// key waits for it ([`KeyError::Unfinished`]), since the data is under another
    /// key: [`migrate`](Guard::migrate), called again, ends it. More than 16
    /// objects with the name are a [`KeyError::NotKnown`].
    ///
    /// **KMIP has no request that makes a key only if there is none.** Where names
    /// are unique, as KMIP says, two programs at once end with one key. On a
    /// server that repeats names (Eviden KMS does) they may make two, and then
    /// one of them at least gets a [`KeyError::Several`]: make the keys of such a
    /// server from one place, or before the programs start.
    ///
    /// A *Create* whose answer did not come, or something that failed after it, is
    /// a [`KeyError::Interrupted`], with what is left in the server and whether the
    /// call can be made again.
    ///
    /// From 2.0.0 on.
    pub fn key_or_create(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
    ) -> Result<KeyInUse, KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(self.found_or_created(client, recipe, name));
        client.ended(ended)
    }

    /// [`key_or_create`](Guard::key_or_create), with the asynchronous client. A
    /// future that is dropped before its end may leave a key with the name, which
    /// the next call finds.
    #[cfg(feature = "tokio")]
    pub async fn key_or_create_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
    ) -> Result<KeyInUse, KeyError> {
        let client = &mut AnyClient::of_async(client);
        let ended = self.found_or_created(client, recipe, name).await;
        client.ended(ended)
    }

    pub(crate) async fn found_or_created(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &str,
        name: &str,
    ) -> Result<KeyInUse, KeyError> {
        let (recipe, _) = self.recipe(recipe)?;
        let request = self.active_at_once(&recipe, name, client.version())?;
        let mut wanted = Wanted {
            recipe: &recipe,
            name,
            place: self.tag(),
            version: client.version(),
            archives: true,
        };
        let found = |key| KeyInUse {
            key,
            created: false,
            left: Vec::new(),
        };
        let there = wanted.named(client, name).await?;
        if let Some(key) = wanted.in_use(&there)? {
            return Ok(found(key));
        }
        wanted.nobody_waits(client).await?;
        // A migration may have ended between the two.
        let there = wanted.named(client, name).await?;
        if let Some(key) = wanted.in_use(&there)? {
            return Ok(found(key));
        }
        let key = match client.send(&request).await {
            Ok(created) => created.unique_identifier,
            Err(why) => return not_created(client, &wanted, why).await,
        };
        let created = Operation::Create;
        if !is_one(&key) {
            let why = Error::UnexpectedResponse("it is no identifier of an object".into());
            let message = format!("a key named {name:?} was made, and its identifier is not known");
            let stop = Stop::Failed(created, why.into());
            let left = wanted.left(None, true);
            return Err(interrupted(client, stop, created, message, left, false));
        }
        self.tell_new_key(
            name,
            &Created {
                unique_identifier: key.clone(),
                public_key: None,
            },
        );
        let left = wanted.left(Some(key.clone()), true);
        if let Err(stop) = wanted.proved(client, &key).await {
            let (may_repeat, what) = match &stop {
                Stop::Failed(Operation::Activate, _) => (
                    true,
                    "was left Pre-Active, and its Activate failed. Make the call again; if it says that the key is Pre-Active, activate the key by its identifier, since the call does not activate what it finds",
                ),
                Stop::Failed(..) => (true, "is not proved to be as asked. Make the call again"),
                Stop::Key(_) => (false, "is not as asked. Do not use it"),
            };
            let message = format!("{key}, just made with the name {name:?}, {what}");
            let during = Operation::GetAttributes;
            return Err(interrupted(client, stop, during, message, left, may_repeat));
        }
        let is_it = |(id, _): &Read| id.to_string() == key.to_string();
        let (message, may_repeat, stop) = match wanted.named(client, name).await {
            Ok(there) => match wanted.in_use(&there) {
                Ok(Some(one)) if one.to_string() == key.to_string() => {
                    return Ok(KeyInUse {
                        key,
                        created: true,
                        left: Vec::new(),
                    });
                }
                Err(KeyError::Several { .. }) if there.iter().any(is_it) => {
                    return Err(wanted.several(&there, Some(left)));
                }
                ended => {
                    let why = ended.err().unwrap_or_else(|| {
                        KeyError::NotKnown(format!("the name {name:?} does not lead to {key}"))
                    });
                    let message = format!(
                        "{key} was just made with the name {name:?}, which does not lead to it. Look at both before making the call again"
                    );
                    (message, false, Stop::Key(why))
                }
            },
            Err(stop) => {
                let message = format!(
                    "{key} was just made with the name {name:?}; whether another key has it too is not known. Make the call again"
                );
                (message, true, stop)
            }
        };
        let during = Operation::Locate;
        Err(interrupted(client, stop, during, message, left, may_repeat))
    }

    /// The *Create* of a key that is *Active* from the start, as the policies let
    /// it be sent.
    fn active_at_once(
        &self,
        recipe: &Recipe,
        name: &str,
        version: Version,
    ) -> Result<CreateRequest, KeyError> {
        let refuse = |why: String| KeyError::Client(Error::Refused(why));
        if is_pair(recipe, "and key_or_create makes symmetric keys")? {
            return Err(refuse(format!(
                "the recipe {:?} makes a key pair, which has two names: key_or_create makes symmetric keys",
                recipe.name()
            )));
        }
        let mut request = self.key_request(recipe.name(), name, version)?;
        if let KeyRequest::Object(request) = &mut request {
            // A policy cannot say a date: it is the only one.
            let date = Attribute::ActivationDate(today() - BEFORE);
            request.attributes.push(date);
        }
        match self.judged(request, version)? {
            KeyRequest::Object(request) => Ok(request),
            KeyRequest::Pair(_) => unreachable!("the recipe is of one key"),
        }
    }
}

/// What there is to give when the *Create* failed with `why`: another may have made
/// the key, or the server may have done it all the same.
async fn not_created(
    client: &mut AnyClient<'_>,
    wanted: &Wanted<'_>,
    why: Failed,
) -> Result<KeyInUse, KeyError> {
    let maybe = why.may_have_been_done();
    let name = wanted.name;
    let (object, found) = match wanted.named(client, name).await {
        Ok(there) => match wanted.in_use(&there) {
            Ok(Some(key)) => {
                let left = maybe.then(|| wanted.left(None, false));
                return Ok(KeyInUse {
                    key,
                    created: false,
                    left: left.into_iter().collect(),
                });
            }
            Err(KeyError::Several { .. }) => {
                let made = maybe.then(|| wanted.left(None, false));
                return Err(wanted.several(&there, made));
            }
            Ok(None) => (None, None),
            Err(other) if !maybe => return Err(other),
            Err(other) => {
                let waits = |(_, read): &&Read| state(&read.attributes) == Some(State::PreActive);
                let one = there.iter().find(waits).map(|(id, _)| id.clone());
                (one, Some(other.to_string()))
            }
        },
        Err(stop) => (None, Some(KeyError::from(stop).to_string())),
    };
    if !maybe {
        return Err(KeyError::Client(client.cause(why)));
    }
    let found = found.map_or_else(String::new, |found| format!(" ({found})"));
    let message = format!(
        "the Create of the key named {name:?} had no answer, and the server may do it later{found}. Do not make the call again yet: wait as long as a request may take in that server, and ask for the key by its name. If nobody has the name then, make the call again"
    );
    let left = wanted.left(object, false);
    let during = Operation::Create;
    let stop = Stop::Failed(during, why);
    Err(interrupted(client, stop, during, message, left, false))
}
