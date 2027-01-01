//! Replacing a key, or a pair, with a new one of the same kind: *Re-key* and what goes
//! before and after it. The rules are of `client::rotation`, for the keys of a policy too.

use std::sync::{Arc, Mutex, PoisonError};

use super::{for_both_clients, of_several};
use crate::Version;
use crate::client::flow::{LOOKS, Sends, after_a_look, looks_again, names_one, now, once, reading};
use crate::client::interrupted::{Done, Interrupted, Left, may_have_been_done};
use crate::client::rotation::{
    self, Asks, KeyProblem, KeyProblemKind, Stop, TO_ROTATE, Wanted, Why,
};
use crate::client::{CallOptions, Client, Error, ErrorKind, Quoted};
use crate::codec::on_one_line;
use crate::protocol::attributes::Attribute;
use crate::protocol::operations::{self, AttributeReference, GetAttributesResponse};
use crate::protocol::{Enumerated, Identifier};
use crate::spec::{Enumeration, LinkType, ObjectType, Operation, State, Tag};
use crate::ttlv::Ttlv;

/// What [`Client::rotate_key`] did: the server has the new key, whatever
/// [`problems`](RotatedKey::problems) says. From 2.0.0 on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RotatedKey {
    /// The new key; of a pair, the private one.
    pub unique_identifier: Identifier,
    /// Of a pair, the new public key.
    pub public_key: Option<Identifier>,
    /// The state of the new key; `None` if it could not be read.
    pub state: Option<State>,
    /// Of a pair, the state of the new public key.
    pub public_state: Option<State>,
    /// The key it replaces, which the server keeps: what decrypts the data that was
    /// encrypted before.
    pub replaced: Identifier,
    /// Of a pair, the public key that was replaced.
    pub replaced_public_key: Option<Identifier>,
    /// The state the server left the replaced key in; `None` if it could not be read.
    pub replaced_state: Option<State>,
    /// Of a pair, the state of the replaced public key.
    pub replaced_public_state: Option<State>,
    /// What is not as it should be although the new key was made. Empty if nothing is.
    pub problems: Vec<KeyProblem>,
}

/// A key to be replaced: refine it, then [`send`](RotateKey::send) it.
#[derive(Debug)]
#[must_use = "it does nothing until it is sent"]
pub struct RotateKey<'c, C = Client> {
    client: &'c mut C,
    key: Identifier,
    options: CallOptions,
    rotating: Rotating,
}

impl<C> RotateKey<'_, C> {
    /// What each request is sent with: settings, a time limit and fields of the header.
    /// What is of one request alone is refused.
    pub fn options(mut self, options: CallOptions) -> Self {
        self.options = options;
        self
    }

    /// Tells `rotating` what is done, for who cancels it from outside: the C library.
    #[doc(hidden)]
    pub fn told(mut self, rotating: &Rotating) -> Self {
        self.rotating = rotating.clone();
        self
    }
}

impl RotateKey<'_, Client> {
    /// Sends the requests, and gives both keys.
    pub fn send(self) -> Result<RotatedKey, Error> {
        let before = self.client.core.sent;
        let done = now(rotated(
            self.client,
            self.key,
            &self.options,
            &self.rotating,
        ));
        done.map_err(|error| error.having_sent(self.client.core.sent != before))
    }
}

#[cfg(feature = "tokio")]
impl RotateKey<'_, crate::aio::Client> {
    /// Sends the requests, and gives both keys.
    ///
    /// **A future that is dropped before its end may leave the key replaced**, and nobody is
    /// told: the new one has its name, unless the server does not move names, and may be
    /// *Pre-Active*. To put a limit to the call, give a time limit to each request
    /// ([`options`](Self::options)) and let it end.
    pub async fn send(self) -> Result<RotatedKey, Error> {
        let before = self.client.core.sent;
        let done = rotated(self.client, self.key, &self.options, &self.rotating).await;
        done.map_err(|error| error.having_sent(self.client.core.sent != before))
    }
}

for_both_clients! {
    /// Replaces a key with a new one of the same kind, which takes its name: a symmetric key
    /// with *Re-key*, and a pair, by its private key, with *Re-key Key Pair*. The program that
    /// looks for the key by its name finds the new one.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::Identifier;
    ///
    /// let rotated = client.rotate_key(Identifier::Name("payments".into())).send()?;
    /// println!("{} takes the place of {}", rotated.unique_identifier, rotated.replaced);
    /// for problem in &rotated.problems {
    ///     eprintln!("{problem}");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// `key` is an identifier, or an [`Identifier::Name`]: then the library looks for the one
    /// *Active* key with that name, in every version of KMIP, and it is an error if there is
    /// none or more than one. A pair whose two keys have one name is given by the identifier of its
    /// private key.
    ///
    /// Before anything changes it reads the key. It is an error, and nothing was done, if it is
    /// not *Active*; if it was replaced already (its *Replacement Object Link*), which the error
    /// says by which key; if it is neither a symmetric key nor the private key of a pair; if the new
    /// key could not protect data, since *Re-key* gives it the *Protect Stop Date* and the
    /// *Deactivation Date* of the old one; or if the server does not say what has to be known.
    /// Of a pair, both keys are looked at.
    ///
    /// **Once the new key is made it does not fail**: what goes wrong then is in
    /// [`problems`](RotatedKey::problems). Look at them: with
    /// [`NameNotMoved`](crate::client::KeyProblemKind::NameNotMoved), say, the new key is not
    /// the one that the name leads to. The new key is read, and it is activated if the server
    /// did not, but not if its algorithm, its length or its usage are others.
    ///
    /// **The old key stays** as the server leaves it, neither revoked nor destroyed: what was
    /// encrypted with it needs it. Keep with the data the identifier of the key that encrypted
    /// it, which *Encrypt* answers with: the name leads to another key now.
    ///
    /// The *Re-key* is sent once, on the connection on which the key was read: if it is lost
    /// before, the key is read again on another, twice, and then it is an error. For a server that
    /// closes after each answer, use
    /// [`Connection::PerRequest`](crate::client::Connection::PerRequest), which has to reach one
    /// server only. If the *Re-key* has no clear answer, it is an
    /// [`Error::Interrupted`], which says how to know whether there is a new key. Rotate a key
    /// from one place: two programs that do it at once may replace it twice.
    ///
    /// The *Offset*, other dates and other attributes are of
    /// [`re_key`](Client::re_key) and [`re_key_key_pair`](Client::re_key_key_pair). This looks
    /// at no policy. From 2.0.0 on.
    pub fn rotate_key(&mut self, key: impl Into<Identifier>) -> RotateKey<'_, Self> {
        RotateKey {
            client: self,
            key: key.into(),
            options: CallOptions::new(),
            rotating: Rotating::default(),
        }
    }
}

/// What a rotation has done so far.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct Rotating(Arc<Mutex<Option<Asked>>>);

/// The request that replaces the key, which was sent, or is about to be.
#[derive(Debug, Clone)]
struct Asked {
    operation: Operation,
    old: Identifier,
    /// The new key; of a pair, the private one and then the public one.
    new: Vec<New>,
}

/// A new key, as far as it is known.
#[derive(Debug, Clone)]
struct New {
    object_type: ObjectType,
    name: Option<String>,
    id: Option<Identifier>,
}

impl Rotating {
    fn set(&self, asked: Option<Asked>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = asked;
    }

    fn get(&self) -> Option<Asked> {
        let asked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        asked.clone()
    }

    /// The end of a rotation that was cancelled, if it had asked for the new key.
    pub fn cancelled(&self) -> Option<Error> {
        let asked = self.get()?;
        let error = refused("the rotation was cancelled half way".into());
        Some(asked.stopped("it was cancelled", error))
    }
}

impl Asked {
    /// The error of a rotation that asked for the new key and does not know how it is.
    fn stopped(self, what: &str, error: Error) -> Error {
        let (old, operation) = (self.old.to_string(), self.operation.name());
        let old = Quoted(&old);
        let known = |new: Option<&New>| {
            let id = new?.id.as_ref()?;
            Some(Quoted(&id.to_string()).to_string())
        };
        let (key, public) = (known(self.new.first()), known(self.new.get(1)));
        let sure = key.is_some() || public.is_some();
        let new = match (key, public) {
            (Some(key), Some(public)) => Some(format!(
                "{key} takes its place, with its public key {public},"
            )),
            (Some(key), None) if self.new.len() > 1 => Some(format!(
                "{key} takes its place, its public key is not known (see its Public Key Link),"
            )),
            (Some(key), None) => Some(format!("{key} takes its place,")),
            (None, Some(public)) => Some(format!(
                "{public} is the new public key, the new private key is not known (see the Private \
                 Key Link of that one),"
            )),
            (None, None) => None,
        };
        let how = match new {
            Some(new) => format!(
                "{new} and may not be Active or have its name: read its State and its Name, and do \
                 not rotate again"
            ),
            None => format!(
                "the server may have made the new key, or make it in a while: look at the \
                 Replacement Object Link of {old}, or for the key that has its name now, before \
                 rotating again"
            ),
        };
        let message = format!("while rotating {old} with {operation}, {what}; {how}");
        let during = match sure {
            true => Operation::GetAttributes,
            false => self.operation,
        };
        let left = self.new.into_iter().map(|new| Left {
            sure: new.id.is_some(),
            why: match new.id {
                Some(_) => "it is the new key".into(),
                None => "the answer of the request that makes it did not come".into(),
            },
            object: new.id,
            name: new.name,
            object_type: new.object_type,
        });
        Interrupted {
            done: vec![Done {
                operation: self.operation,
                object: Some(self.old),
                sure,
            }],
            left: left.collect(),
            may_repeat: false,
            ..Interrupted::new(during, message, error)
        }
        .into()
    }
}

/// A client as the rules ask for it.
struct Asking<'c, C> {
    client: &'c mut C,
    reads: CallOptions,
    changes: CallOptions,
    on: On,
    /// The key that the new one that is looked at took the place of.
    replaced: Option<String>,
}

/// Where what is asked for goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum On {
    /// A connection that may be new. What changes a key goes on the one that there is.
    Any,
    /// The same, until the first answer: what follows goes where that one came from.
    First,
    /// The connection that there is, or nowhere.
    This,
    /// That of the *Re-key*; and once it is lost, as `Any`.
    ReKey,
}

impl<C: Sends> Asks for Asking<'_, C> {
    type Failed = Error;

    fn version(&self) -> Version {
        self.client.version()
    }

    async fn ask_for<O: operations::Operation>(
        &mut self,
        request: &O,
    ) -> Result<O::Response, Error> {
        // What changes a key goes only where the key was read.
        let changes = rotation::only_once(O::OPERATION);
        let stays = changes || matches!(self.on, On::This | On::ReKey);
        let mut options = match changes {
            true => self.changes.clone(),
            false => self.reads.clone(),
        };
        if stays {
            // However many times it was lost.
            options.opens = after_a_look(self.client, 0);
        }
        let answer = self.client.ask(request, &options).await;
        match (self.on, &answer) {
            (On::First, Ok(_)) => self.on = On::This,
            (On::ReKey, Err(error)) if error.is_connection_failure() => {
                self.on = On::Any;
                if !changes {
                    return self.client.ask(request, &self.reads).await;
                }
            }
            _ => {}
        }
        answer
    }

    fn to_prove(&self) -> &'static [Tag] {
        &[Tag::Link, Tag::ReplacedObjectLink]
    }

    fn is_made(&self, read: &GetAttributesResponse, named: bool) -> bool {
        self.on == On::ReKey || named || replaced(read) == self.replaced
    }

    fn is_read_again(failed: &Error) -> bool {
        failed.is_connection_failure() && failed.nothing_was_sent()
    }

    fn is_lost(failed: &Error) -> bool {
        failed.is_connection_failure()
    }
}

/// Not [`Error::Refused`], which is of a request hook, and whose text says so.
fn refused(why: String) -> Error {
    Error::Stopped(ErrorKind::Refused, why)
}

impl From<Stop<Error>> for Error {
    fn from(stop: Stop<Error>) -> Error {
        match stop {
            Stop::Failed(error) => error,
            Stop::Why(Why::NotKnown(why)) => Error::UnexpectedResponse(why),
            Stop::Why(why) => refused(why.to_string()),
        }
    }
}

/// A key that can be replaced, as it was read.
struct Old {
    id: Identifier,
    /// What the new one has to have.
    is: Vec<Ttlv>,
    /// What the server does not say of it, and so is not compared.
    unsaid: Vec<Tag>,
    names: Vec<String>,
}

/// What is read of it: the links too, to know which is the public key and which the new one.
fn read_of_it() -> impl Iterator<Item = AttributeReference> {
    let links = [Tag::Link, Tag::PublicKeyLink, Tag::ReplacementObjectLink];
    TO_ROTATE.into_iter().chain(links).map(Into::into)
}

/// The object that took the place of `id`, by what was read of it: a link to itself is none.
fn replacement<'a>(id: &Identifier, read: &'a GetAttributesResponse) -> Option<&'a Identifier> {
    let itself = id.to_string();
    read.attributes
        .iter()
        .filter_map(|attribute| match attribute {
            Attribute::Link(link) if link.link_type == LinkType::ReplacementObjectLink => {
                Some(&link.linked_object)
            }
            Attribute::ReplacementObjectLink(to) => Some(to),
            _ => None,
        })
        .find(|to| to.to_string() != itself)
}

/// The object whose place this one took.
fn replaced(read: &GetAttributesResponse) -> Option<String> {
    let mut links = read
        .attributes
        .iter()
        .filter_map(|attribute| match attribute {
            Attribute::Link(link) if link.link_type == LinkType::ReplacedObjectLink => {
                Some(&link.linked_object)
            }
            Attribute::ReplacedObjectLink(to) => Some(to),
            _ => None,
        });
    links.next().map(Identifier::to_string)
}

fn type_of(read: &GetAttributesResponse) -> Option<Enumerated<ObjectType>> {
    read.attributes
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::ObjectType(of) => Some(*of),
            _ => None,
        })
}

impl Old {
    /// What was read of the key, if it can be replaced.
    fn of(
        id: Identifier,
        read: &GetAttributesResponse,
        pair: bool,
        who: &str,
        version: Version,
    ) -> Result<Old, Error> {
        if let Some(new) = replacement(&id, read) {
            return Err(refused(format!(
                "{who} was already replaced by {new}: rotate that one, by its identifier (of a \
                 pair, by that of its private key). To replace this one once more all the same, \
                 send a Re-key: what it makes may have no name"
            )));
        }
        if let Some(tag) = rotation::unread_replacement(read) {
            return Err(Error::UnexpectedResponse(format!(
                "a {} of {who} cannot be read: whether it was already replaced is not known",
                tag.name()
            )));
        }
        if let Some(tag) = rotation::unread(read, &[Tag::State, Tag::Name]) {
            let what = format!("the {} of {who} cannot be read", tag.name());
            return Err(Error::UnexpectedResponse(what));
        }
        match rotation::state(&read.attributes) {
            Some(State::Active) => {}
            Some(state) => {
                return Err(refused(format!(
                    "{who} is {}: only an Active key is rotated",
                    state.name()
                )));
            }
            None => {
                let what = format!("the server does not say the State of {who}");
                return Err(Error::UnexpectedResponse(what));
            }
        }
        rotation::lasts(read, pair, None, who).map_err(Stop::Why)?;
        let is: Vec<Ttlv> = (read.attributes.iter())
            .filter_map(|attribute| attribute.encode(version).ok())
            .filter(|item| item.tag == Tag::ObjectType || rotation::is_compared(item))
            .collect();
        let compared = [
            Tag::CryptographicAlgorithm,
            Tag::CryptographicLength,
            Tag::CryptographicUsageMask,
        ];
        let said = |tag: &Tag| is.iter().any(|item| item.tag == *tag);
        Ok(Old {
            id,
            unsaid: compared.into_iter().filter(|tag| !said(tag)).collect(),
            is,
            names: rotation::names_in(&read.attributes),
        })
    }
}

/// The key that is asked for, and its public key if it is of a pair, as they were read on
/// one connection: `looked` is how many times it was lost since the key was read.
async fn in_use<C: Sends>(
    asking: &mut Asking<'_, C>,
    key: &Identifier,
    looked: &mut usize,
) -> Result<(Old, Option<Old>), Error> {
    loop {
        asking.on = On::First;
        let read = both_keys(asking, key).await;
        let answered = asking.on == On::This;
        asking.on = On::Any;
        match read {
            Err(error) if answered && error.is_connection_failure() && *looked < LOOKS => {
                *looked += 1;
            }
            read => return read,
        }
    }
}

async fn both_keys<C: Sends>(
    asking: &mut Asking<'_, C>,
    key: &Identifier,
) -> Result<(Old, Option<Old>), Error> {
    let (old, public, who) = the_key(asking, key).await?;
    let Some(id) = public else {
        return Ok((old, None));
    };
    let read = rotation::attributes(asking, &id, read_of_it()).await?;
    let who = format!("{id}, the public key of {who},");
    let public = Old::of(id, &read, true, &who, asking.client.version())?;
    Ok((old, Some(public)))
}

/// The key that is asked for; its public key, if it is of a pair; and what it is called.
async fn the_key<C: Sends>(
    asking: &mut Asking<'_, C>,
    key: &Identifier,
) -> Result<(Old, Option<Identifier>, String), Error> {
    let version = asking.client.version();
    let (id, read) = match key {
        Identifier::Name(name) => {
            let also: Vec<_> = read_of_it().collect();
            rotation::find(asking, name, &also).await?
        }
        id => {
            let read = rotation::attributes(asking, id, read_of_it()).await?;
            let its = &read.unique_identifier;
            if !names_one(its) || its.to_string() != id.to_string() {
                let what = format!("of the key {id}, the server answered about {its}");
                return Err(Error::UnexpectedResponse(what));
            }
            (id.clone(), read)
        }
    };
    let who = match key {
        Identifier::Name(name) => format!("{id}, named {name:?},"),
        _ => id.to_string(),
    };
    let pair = match type_of(&read).map(|of| (of, of.known())) {
        Some((_, Some(ObjectType::SymmetricKey))) => false,
        Some((_, Some(ObjectType::PrivateKey))) => true,
        Some((_, Some(ObjectType::PublicKey))) => {
            return Err(refused(format!(
                "{who} is a public key: a pair is rotated by its private key"
            )));
        }
        Some((of, _)) => {
            return Err(refused(format!(
                "{who} is a {of}: only symmetric keys and pairs are rotated"
            )));
        }
        None => {
            let what = format!("the server does not say the Object Type of {who}");
            return Err(Error::UnexpectedResponse(what));
        }
    };
    let id_text = id.to_string();
    let old = Old::of(id, &read, pair, &who, version)?;
    let public = match pair {
        true => Some(
            rotation::public_key(&old.id, &read.attributes).ok_or_else(|| {
                Error::UnexpectedResponse(format!(
                    "the server does not say which is the public key of {who} and both are replaced"
                ))
            })?,
        ),
        false => None,
    };
    Ok((old, public, id_text))
}

async fn rotated<C: Sends>(
    client: &mut C,
    key: Identifier,
    options: &CallOptions,
    rotating: &Rotating,
) -> Result<RotatedKey, Error> {
    of_several(options)?;
    key.outside_a_batch().map_err(Error::InvalidRequest)?;
    let mut asking = Asking {
        client,
        reads: reading(options),
        changes: once(options),
        on: On::Any,
        replaced: None,
    };
    // How many times the connection was lost between the look and the request.
    let mut looked = 0;
    let (old, public, new, new_public) = loop {
        let (old, public) = in_use(&mut asking, &key, &mut looked).await?;
        let pair = public.is_some();
        let new = |object_type, old: &Old| New {
            object_type,
            name: old.names.first().cloned(),
            id: None,
        };
        let (operation, object_type) = match pair {
            true => (Operation::ReKeyKeyPair, ObjectType::PrivateKey),
            false => (Operation::ReKey, ObjectType::SymmetricKey),
        };
        let both = [
            Some(new(object_type, &old)),
            (public.as_ref()).map(|public| new(ObjectType::PublicKey, public)),
        ];
        let mut asked = Asked {
            operation,
            old: old.id.clone(),
            new: both.into_iter().flatten().collect(),
        };
        // Said before it is known: who cancels it now has to be told.
        rotating.set(Some(asked.clone()));
        let error = match rotation::re_key(&mut asking, &old.id, pair, None).await {
            Ok((new, new_public)) => {
                let ids = [Some(new.clone()), new_public.clone()];
                for (asked, id) in asked.new.iter_mut().zip(ids) {
                    asked.id = id;
                }
                rotating.set(Some(asked));
                break (old, public, new, new_public);
            }
            Err(error) => error,
        };
        if may_have_been_done(&error) {
            let olds = [Some(&old), public.as_ref()];
            for (at, old) in olds.into_iter().flatten().enumerate() {
                asked.new[at].id = made(&mut asking, &old.id).await;
                rotating.set(Some(asked.clone()));
            }
            return Err(asked.stopped("it had no clear answer", error));
        }
        rotating.set(None);
        if !looks_again(&error, looked) {
            return Err(error);
        }
        looked += 1;
    };
    Ok(finished(&mut asking, (old, public), (new, new_public)).await)
}

/// The key that took the place of `old`, which none had taken before, if the server says it.
async fn made<C: Sends>(asking: &mut Asking<'_, C>, old: &Identifier) -> Option<Identifier> {
    let links = [Tag::Link.into(), Tag::ReplacementObjectLink.into()];
    let read = rotation::attributes(asking, old, links).await.ok()?;
    replacement(old, &read).map(|to| rotation::named_by(to, old))
}

/// Looks at the new keys and at the old ones, and leaves the new ones *Active*. Nothing here
/// hides that there are new ones.
async fn finished<C: Sends>(
    asking: &mut Asking<'_, C>,
    (old, old_public): (Old, Option<Old>),
    (new, new_public): (Identifier, Option<Identifier>),
) -> RotatedKey {
    let version = asking.client.version();
    let mut problems = Vec::new();
    let mut rotated = RotatedKey {
        unique_identifier: new,
        public_key: new_public,
        state: None,
        public_state: None,
        replaced: old.id.clone(),
        replaced_public_key: old_public.as_ref().map(|public| public.id.clone()),
        replaced_state: None,
        replaced_public_state: None,
        problems: Vec::new(),
    };
    let new = [
        Some(&rotated.unique_identifier),
        rotated.public_key.as_ref(),
    ];
    let of_old = [Some(&old), old_public.as_ref()];
    let old_ids = of_old.iter().flatten().map(|old| &old.id);
    let (mut states, mut left) = ([None; 2], [None; 2]);
    if let Some(problem) = rotation::none_new(new.into_iter().flatten(), old_ids) {
        problems.push(problem);
    } else {
        asking.on = On::ReKey;
        for (at, (id, old)) in new.into_iter().zip(of_old).enumerate() {
            let (Some(id), Some(old)) = (id, old) else {
                continue;
            };
            let wanted = Wanted {
                names: &old.names,
                ..Wanted::default()
            };
            asking.replaced = Some(old.id.to_string());
            let who = format!("the new key {id}");
            let of = ("the key it replaces", "has");
            let is_same = |read: &_| rotation::same(read, &old.is, of, version, &who);
            let end = rotation::finish(asking, id, &wanted, is_same, &mut problems).await;
            states[at] = end.state;
            for tag in &old.unsaid {
                problems.push(KeyProblem {
                    kind: KeyProblemKind::Unread,
                    message: format!(
                        "the server does not say the {} of the replaced key {}: it is not known whether the new key {id} has the same",
                        tag.name(),
                        old.id
                    ),
                });
            }
        }
        for (at, old) in of_old.into_iter().enumerate() {
            if let Some(old) = old {
                left[at] = rotation::left(asking, &old.id, &old.names, &mut problems).await;
            }
        }
    }
    for problem in &mut problems {
        problem.message = on_one_line(&problem.message).into_owned();
    }
    [rotated.state, rotated.public_state] = states;
    [rotated.replaced_state, rotated.replaced_public_state] = left;
    rotated.problems = problems;
    rotated
}
