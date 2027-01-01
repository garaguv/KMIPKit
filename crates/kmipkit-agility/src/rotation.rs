//! Keys by name, and their rotation (decision 0039). Nothing here destroys or
//! revokes a key; and once *Re-key* is done, no later failure
//! hides the identifier of the new key.

use std::collections::HashSet;
use std::fmt;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kmipkit::client::{CallOptions, Interrupted, Left, UnreadableAttributes, may_have_been_done};
use kmipkit::pages::{After, Pages};
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::operations::{
    ActivateRequest, AddAttributeRequest, AttributeReference, DecryptRequest, DecryptResponse,
    EncryptRequest, EncryptResponse, GetAttributesRequest, GetAttributesResponse, LocateRequest,
    ModifyAttributeRequest, Operation, ReKeyKeyPairRequest, ReKeyRequest,
};
use kmipkit::protocol::{self, Identifier};
use kmipkit::spec::{
    self, CryptographicUsageMask, Enumeration, LinkType, Mask, ObjectType, ResultStatus, State, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version};

use crate::inventory::Within;
use crate::names::one_line;
use crate::steps::{Mail, SendFailure, only_once};
use crate::{Created, Finding, FindingKind, Guard, Makes, PolicyTag, Recipe, names, report, tag};

/// How a [`Guard::rotate`] is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct RotateOptions {
    /// *Offset*: the seconds from the rotation until the new key is
    /// *Active*, for an overlap with the old one. `None` (the default): the
    /// new key is *Active* at once.
    ///
    /// The name moves to the new key at once all the same, so until the
    /// offset passes [`Guard::key`] finds no *Active* key with it: the
    /// program goes on with the identifier of the old key
    /// ([`Rotated::replaced`]), if the server left it *Active*
    /// ([`Rotated::replaced_state`]). Cosmian KMS does not: there, no key
    /// encrypts until the offset passes.
    pub offset: Option<u32>,
}

impl RotateOptions {
    /// Sets [`offset`](RotateOptions::offset), in seconds.
    pub fn offset(mut self, seconds: u32) -> RotateOptions {
        self.offset = Some(seconds);
        self
    }
}

/// What a [`Guard::rotate`] or a [`Guard::migrate`] did: the server has the
/// new key, whatever [`problems`](Rotated::problems) says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rotated {
    /// The new key, which has the name now, unless a problem says it does
    /// not ([`RotationProblemKind::NameNotMoved`]).
    pub created: Created,
    /// The state of the new key (of a pair, the private one); `None` if it
    /// could not be read.
    pub state: Option<State>,
    /// For a key pair, the state of the new public key.
    pub public_state: Option<State>,
    /// The key it replaces, which the server keeps, without its name: what
    /// decrypts the data encrypted before. For a key pair, `public_key` is
    /// `None` if the server did not say which it is.
    pub replaced: Created,
    /// The state the server left the replaced key in, read afterwards;
    /// `None` if it could not be read.
    pub replaced_state: Option<State>,
    /// For a key pair, the state of the replaced public key.
    pub replaced_public_state: Option<State>,
    /// What is not as it should be although the new key was made. Empty if
    /// nothing is.
    pub problems: Vec<RotationProblem>,
}

/// Something that is not as it should be after a [`Guard::rotate`], a
/// [`Guard::migrate`] or a [`renew_certificate`](crate::renew_certificate).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RotationProblem {
    /// What it is, for a program to decide by.
    pub kind: RotationProblemKind,
    /// The same in words, with the identifier of the key.
    pub message: String,
}

impl fmt::Display for RotationProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// Puts each message on one line ([`one_line`]): it names keys as the server
/// does.
pub(crate) fn on_one_line(problems: &mut [RotationProblem]) {
    for problem in problems {
        problem.message = one_line(&problem.message);
    }
}

/// What a [`RotationProblem`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RotationProblemKind {
    /// A new key does not have the name of the key it replaces, or not
    /// alone: another program rotated that one first, or the server does
    /// not move names. [`Guard::key`] gives another key, or none. A
    /// migration always has it when it stopped before its end.
    NameNotMoved,
    /// A new key is not *Active*, and does not wait for an *Offset*.
    NotActive,
    /// The *Protect Stop Date* or the *Deactivation Date* of a new key has
    /// passed, or comes before its recipe's next rotation.
    Dates,
    /// With an *Offset*, a replaced key was not left *Active*: nothing
    /// protects data until it passes. Of a renewal, with or without one: the
    /// server did not leave the replaced certificate *Active*.
    ReplacedNotActive,
    /// A new key does not have the mark of the policies in force
    /// ([`FindingKind::NotMarked`]).
    NotMarked,
    /// Something could not be read, so it is not known to be right.
    Unread,
    /// The server made a key that is not what the recipe says, or answered
    /// with the one to replace. A rotation neither activates nor marks it; a
    /// migration does not move the name to it.
    NotAsRecipe,
    /// Of a migration: the links between the old key and the new one could
    /// not be written, or one of the two has another: another program
    /// replaces the key too. The name was not moved.
    NotLinked,
    /// Of a migration: the replaced key has other names, which still lead
    /// to it.
    OtherNames,
    /// Of a renewal (from 1.2.0 on): the new certificate is not for the
    /// subject, the names or the key it had to be, or the server answered
    /// with the one to replace. Do not install it.
    NotAsReplaced,
    /// Of a migration (from 2.0.0 on): the [trial](crate::MigrateOptions::trial) of
    /// the new pair could not be made, as when the program may not sign. The name
    /// was not moved.
    NotTried,
    /// Of a migration (from 2.0.0 on): in the trial, the server did not say *Valid* of
    /// what the new pair signed, or said it of another text. The name was not moved.
    WrongAnswer,
}

/// Why a function of the [`Guard`] that takes the name of a key gave
/// nothing. Each text names the key and says what was found.
///
/// With `?` it becomes an [`Error`]: [`KeyError::Client`], the one it has; a
/// [`KeyError::Interrupted`], an [`Error::Interrupted`]; any
/// other, an [`Error::LaterRequest`] that has inside an [`Error::Refused`] with
/// its text, since the server was asked before (from 1.6.0 on). Only a
/// [`KeyError::NotVerified`] whose `nothing_was_sent` is true is the
/// [`Error::Refused`] alone.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyError {
    /// No *Active* key has the name. If a *Pre-Active* one has, the text
    /// has its identifier.
    NotFound(String),
    /// More than one *Active* key has the name; or, in
    /// [`Guard::key_or_create`], more than one object and none is *Active*.
    #[non_exhaustive]
    Several {
        /// What was found, in words.
        message: String,
        /// The objects found, which may not be all (from 2.0.0 on).
        ids: Vec<Identifier>,
        /// The one that [`Guard::key_or_create`] made, or may have made (from
        /// 2.0.0 on).
        made: Option<Box<Left>>,
    },
    /// The key in use is not what the recipe says (its type, algorithm,
    /// length or usage mask, or that it is *Sensitive* or not *Extractable*),
    /// or its mark names another recipe. If it is
    /// what the recipe said before, [`Guard::migrate`] replaces it.
    NotAsRecipe(String),
    /// The server did not say something that has to be known, or what it
    /// says cannot be: it did not look at the name it was asked for, it
    /// hides the length of the key, a date is in the future.
    NotKnown(String),
    /// The new key could not protect data: its *Protect Stop Date* or its
    /// *Deactivation Date*, which *Re-key* takes from the old one, would
    /// have passed. Or, for [`Guard::reencrypt`], that of the key in use has.
    Expired(String),
    /// There are keys of a migration that did not end, or that another
    /// program is doing. It has their identifiers. Of
    /// [`Guard::key_or_create`]: a key waits for the name, and
    /// [`Guard::migrate`], called again, ends the migration if no program is at
    /// it. Of [`Guard::migrate`]: they are not proved to be one the replacement of
    /// the other, and it does not go on from them.
    Unfinished(Box<crate::Unfinished>),
    /// The server does not re-encrypt without giving the plaintext to the
    /// program, which did not allow it
    /// ([`ReencryptOptions::through_the_client`](crate::ReencryptOptions)).
    /// The data was not touched.
    PlaintextNeeded(String),
    /// What the server gave for the data under the new key is not that
    /// data, or cannot be decrypted: it is not given to the program, which
    /// keeps the data it has.
    WrongData(String),
    /// [`Guard::verify_dual`]: the signatures asked for are not both valid.
    #[non_exhaustive]
    NotVerified {
        /// What each is, in words.
        message: String,
        /// What each is; `None` if they were not looked at, being the same
        /// key or signature twice, or keys of the same algorithm and length.
        checks: Option<[crate::SignatureCheck; 2]>,
        /// Whether it was refused before any request was sent (from 1.6.0 on).
        nothing_was_sent: bool,
    },
    /// [`Guard::key_or_create`] stopped after its *Create*, which was done or may
    /// have been: what is left in the server, and whether to make the call again.
    /// From 2.0.0 on.
    Interrupted(Box<Interrupted>),
    /// A request failed, the policies refused it, or no policy in force has
    /// the recipe. What is refused after other requests of the call were sent
    /// is an [`Error::LaterRequest`] (from 1.6.0 on).
    Client(Error),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::NotFound(text)
            | KeyError::Several { message: text, .. }
            | KeyError::NotAsRecipe(text)
            | KeyError::NotKnown(text)
            | KeyError::Expired(text)
            | KeyError::PlaintextNeeded(text)
            | KeyError::WrongData(text)
            | KeyError::NotVerified { message: text, .. } => f.write_str(&one_line(text)),
            KeyError::Unfinished(unfinished) => unfinished.fmt(f),
            KeyError::Interrupted(it) => {
                f.write_str(&one_line(&format!("{}: {}", it.message, it.error)))
            }
            KeyError::Client(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for KeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // Its text is the error's own already.
            KeyError::Client(error) => error.source(),
            KeyError::Interrupted(it) => Some(&*it.error),
            _ => None,
        }
    }
}

impl KeyError {
    pub(crate) fn several(message: String, ids: Vec<Identifier>) -> KeyError {
        KeyError::Several {
            message,
            ids,
            made: None,
        }
    }

    /// The same, of a procedure that had sent a request or not: one that had
    /// does not say that nothing was sent.
    pub(crate) fn after(self, sent: bool) -> KeyError {
        match self {
            KeyError::Client(why) if sent && why.nothing_was_sent() => {
                KeyError::Client(Error::LaterRequest(Box::new(why)))
            }
            KeyError::NotVerified {
                message, checks, ..
            } => KeyError::NotVerified {
                message,
                checks,
                nothing_was_sent: !sent,
            },
            why => why,
        }
    }
}

impl From<Error> for KeyError {
    fn from(error: Error) -> KeyError {
        KeyError::Client(error)
    }
}

impl From<KeyError> for Error {
    fn from(error: KeyError) -> Error {
        match error {
            KeyError::Client(error) => error,
            KeyError::Interrupted(it) => Error::Interrupted(it),
            other @ KeyError::NotVerified {
                nothing_was_sent: true,
                ..
            } => Error::Refused(other.to_string()),
            other => Error::LaterRequest(Box::new(Error::Refused(other.to_string()))),
        }
    }
}

/// Why a request of a procedure has no answer.
pub(crate) enum Failed {
    Here(Error),
    /// A failure of another language's client, which keeps its own error
    /// ([`Steps`](crate::Steps)): which of those it told, from 1, and what it
    /// says.
    There(usize, Box<SendFailure>),
    /// The [time](Within) of the procedure is over, and why: it was not sent.
    Over(String),
}

impl Failed {
    /// Whether the connection failed, or there is no more time: nothing more is
    /// asked for.
    pub(crate) fn lost(&self) -> bool {
        match self {
            Failed::Here(error) => error.is_connection_failure(),
            Failed::There(_, why) => why.connection_lost,
            Failed::Over(_) => true,
        }
    }

    /// Whether the server says that it did not do it.
    pub(crate) fn is_refusal(&self) -> bool {
        let status = match self {
            Failed::Here(Error::Server { status, .. }) => Some(*status),
            Failed::There(_, why) => why.result_status,
            _ => None,
        };
        use ResultStatus::{OperationFailed, OperationUndone};
        matches!(
            status.and_then(|status| status.known()),
            Some(OperationFailed | OperationUndone)
        )
    }

    /// Whether the server may have done it all the same.
    pub(crate) fn may_have_been_done(&self) -> bool {
        match self {
            Failed::Here(error) => may_have_been_done(error),
            Failed::There(_, why) => !self.is_refusal() && !why.nothing_was_sent,
            Failed::Over(_) => false,
        }
    }

    /// The value of a request that the server has not answered yet.
    pub(crate) fn correlation_value(&self) -> Option<Vec<u8>> {
        match self {
            Failed::Here(Error::Pending(value)) => Some(value.clone()),
            Failed::There(_, why) => why.correlation_value.clone(),
            _ => None,
        }
    }
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failed::Here(error) => error.fmt(f),
            Failed::There(_, why) => f.write_str(&why.message),
            Failed::Over(message) => f.write_str(message),
        }
    }
}

impl From<Error> for Failed {
    fn from(error: Error) -> Failed {
        Failed::Here(error)
    }
}

impl From<Failed> for Error {
    fn from(failed: Failed) -> Error {
        match failed {
            Failed::Here(error) => error,
            Failed::There(_, why) => Error::Refused(why.message),
            // Only a list fails for it: of each object it is told apart.
            Failed::Over(why) => {
                let reason = format!("the server does not end its list: {why}");
                let tag = Tag::UniqueIdentifier.into();
                Error::InvalidResponse(protocol::Error::Invalid { tag, reason })
            }
        }
    }
}

impl From<Failed> for KeyError {
    fn from(failed: Failed) -> KeyError {
        KeyError::Client(failed.into())
    }
}

/// A client of any kind, so that each procedure is written once, as
/// asynchronous; with the synchronous client it never waits ([`now`]).
pub(crate) struct AnyClient<'a> {
    over: Over<'a>,
    /// Whether a request may have reached the server.
    sent: bool,
    /// How long the procedure may ask for more, if it has a limit.
    pub(crate) within: Option<Within>,
}

enum Over<'a> {
    Sync(&'a mut Client),
    #[cfg(feature = "tokio")]
    Async(&'a mut kmipkit::aio::Client),
    /// The client of another language, on the other side of the C ABI.
    Steps(Version, &'a Mail),
}

impl<'a> AnyClient<'a> {
    fn new(over: Over<'a>) -> AnyClient<'a> {
        AnyClient {
            over,
            sent: false,
            within: None,
        }
    }

    pub(crate) fn of(client: &'a mut Client) -> AnyClient<'a> {
        AnyClient::new(Over::Sync(client))
    }

    #[cfg(feature = "tokio")]
    pub(crate) fn of_async(client: &'a mut kmipkit::aio::Client) -> AnyClient<'a> {
        AnyClient::new(Over::Async(client))
    }

    pub(crate) fn of_steps(version: Version, mail: &'a Mail) -> AnyClient<'a> {
        AnyClient::new(Over::Steps(version, mail))
    }

    pub(crate) fn version(&self) -> Version {
        match &self.over {
            Over::Sync(client) => client.version(),
            #[cfg(feature = "tokio")]
            Over::Async(client) => client.version(),
            Over::Steps(version, _) => *version,
        }
    }

    /// `why` a procedure with this client failed: one that had sent a request
    /// does not say that nothing was sent.
    pub(crate) fn later(&self, why: impl Into<Error>) -> Error {
        let why = why.into();
        match self.sent && why.nothing_was_sent() {
            true => Error::LaterRequest(Box::new(why)),
            false => why,
        }
    }

    /// `why` as the error the procedure ends with, although other requests came
    /// after: who sent it is told which it was.
    pub(crate) fn cause(&self, why: Failed) -> Error {
        if let (Over::Steps(_, mail), Failed::There(number, _)) = (&self.over, &why) {
            mail.ends_by(*number);
        }
        why.into()
    }

    /// The same of what a procedure gave.
    pub(crate) fn ended<T>(&self, result: Result<T, KeyError>) -> Result<T, KeyError> {
        result.map_err(|why| why.after(self.sent))
    }

    pub(crate) async fn send<O: Operation>(&mut self, request: &O) -> Result<O::Response, Failed> {
        // INTEROP
        // Date:     2026-12-15
        // Server:   Cosmian KMS 5.30.0
        // Change:   an attribute that cannot be read does not fail the
        //           answer, whatever the client's setting: it is kept apart,
        //           and is as good as not said if it matters here.
        // Reason:   after a Re-key both keys have a Rotate Interval written
        //           as a Long Integer (D7 of docs/interop/): under a policy
        //           with a rule on it, no key rotated could be read for an
        //           inventory. Nothing is sent differently.
        // Standard: KMIP 2.1 §4.51, Rotate Interval is an Interval.
        // Tested:   `an_attribute_that_cannot_be_read_hides_no_other`.
        let mut options = CallOptions::new().unreadable_attributes(UnreadableAttributes::Keep);
        options.once = only_once(O::OPERATION);
        if let Some(why) = self.within.as_ref().and_then(Within::over) {
            return Err(Failed::Over(why));
        }
        let answer = match &mut self.over {
            Over::Sync(client) => client.send_with(request, &options),
            #[cfg(feature = "tokio")]
            Over::Async(client) => client.send_with(request, &options).await,
            Over::Steps(version, mail) => return mail.exchange(request, *version).await,
        };
        self.sent |= !matches!(&answer, Err(why) if why.nothing_was_sent());
        Ok(answer?)
    }

    /// The attributes `wanted` of `id`, without those this version of KMIP
    /// does not have. A link by a *Name Reference* is given with the identifier
    /// of the object that has the name.
    pub(crate) async fn attributes(
        &mut self,
        id: &Identifier,
        wanted: impl IntoIterator<Item = AttributeReference>,
    ) -> Result<GetAttributesResponse, Failed> {
        let version = self.version();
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
        let mut read = self.send(&request).await?;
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
                && let Some(id) = self.named(name).await?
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
    async fn named(&mut self, name: &str) -> Result<Option<Identifier>, Failed> {
        let found = match self.two(&[Attribute::Name(Name::new(name))]).await {
            Err(why) if why.lost() => return Err(why),
            Err(_) | Ok((_, Some(_))) => return Ok(None),
            Ok((found, None)) => found.ids,
        };
        let mut own = None;
        for id in found {
            let request = GetAttributesRequest::default().with(|made| {
                made.unique_identifier = Some(id.clone());
                made.attribute_references = vec![Tag::Name.into(), Tag::State.into()];
            });
            let read = match self.send(&request).await {
                Err(why) if why.lost() => return Err(why),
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

    /// What a *Locate* of these attributes finds, up to two objects, which is as many
    /// as say that there is not only one; and if fewer came, why they may not be all
    /// ([`Pages`]). A server that says how many there are is asked once.
    async fn two(&mut self, attributes: &[Attribute]) -> Result<(Pages, Option<String>), Failed> {
        let (mut found, mut offset) = (Pages::default(), None);
        loop {
            let request = LocateRequest::default().with(|made| {
                made.maximum_items = Some(2);
                made.offset_items = offset;
                made.attributes = attributes.to_vec();
            });
            let page = self.send(&request).await?;
            let after = found.add(page.unique_identifiers, page.located_items);
            match after {
                _ if found.ids.len() > 1 => return Ok((found, None)),
                After::Ask(next) => offset = Some(next),
                After::Whole => return Ok((found, None)),
                After::Part(why) => return Ok((found, Some(why))),
            }
        }
    }

    /// In one message, pairs of a *Decrypt* whose *Data* the server is asked
    /// not to return (*Ephemeral*) and an *Encrypt*. The first failure, if
    /// any fails.
    pub(crate) async fn decrypt_then_encrypt(
        &mut self,
        pairs: &[(DecryptRequest, EncryptRequest)],
    ) -> Result<Vec<(DecryptResponse, EncryptResponse)>, Failed> {
        macro_rules! batch {
            ($client:expr, $($wait:tt)*) => {{
                let mut batch = $client.batch().once();
                let mut added = Vec::new();
                for (decrypt, encrypt) in pairs {
                    let decrypted = batch.add(decrypt)?;
                    batch.ephemeral(&decrypted)?;
                    added.push((decrypted, batch.add(encrypt)?));
                }
                let results = batch.send()$($wait)*?;
                let answers = added.iter().map(|(decrypted, encrypted)| {
                    Ok((results.get(decrypted)?, results.get(encrypted)?))
                });
                answers.collect()
            }};
        }
        match &mut self.over {
            Over::Sync(client) => batch!(client,),
            #[cfg(feature = "tokio")]
            Over::Async(client) => batch!(client, .await),
            Over::Steps(version, mail) => mail.exchange_pairs(pairs, *version).await,
        }
    }
}

/// The result of a procedure run with [`AnyClient::of`].
pub(crate) fn now<F: Future>(procedure: F) -> F::Output {
    match pin!(procedure).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => unreachable!("the synchronous client does not wait"),
    }
}

/// The *State* among `attributes`.
pub(crate) fn state(attributes: &[Attribute]) -> Option<State> {
    attributes.iter().find_map(|attribute| match attribute {
        Attribute::State(state) => state.known(),
        _ => None,
    })
}

/// How far ahead of this machine's clock a date of the server may be.
const CLOCKS_APART: i64 = 300;

/// The time of this machine, in seconds since 1970.
pub(crate) fn today() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .unwrap_or(0)
}

pub(crate) fn date(read: &GetAttributesResponse, wanted: Tag) -> Option<i64> {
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
pub(crate) fn unread(read: &GetAttributesResponse, tags: &[Tag]) -> Option<Tag> {
    let unread = |tag: &&Tag| read.unread_attributes.iter().any(|item| item.tag == **tag);
    tags.iter().find(unread).copied()
}

/// Since when the key with the attributes `read` is in use: the later of two
/// dates. *Re-key* without an *Offset* copies the *Activation Date* of the
/// old key (KMIP 2.1 §6.1.46), so that date alone would leave a key due for
/// ever; and the *Initial Date* alone would count the time before a key
/// could be used. `None` if the server does not say.
fn since(read: &GetAttributesResponse) -> Option<i64> {
    if unread(read, &[Tag::ActivationDate]).is_some() {
        return None;
    }
    let made = date(read, Tag::InitialDate)?;
    Some(date(read, Tag::ActivationDate).map_or(made, |active| active.max(made)))
}

/// Whether the key with the attributes `read` is older than `every`, by the
/// server's dates and this machine's clock; `None` if they do not say, or
/// are in the future, which one of the two clocks has wrong.
pub(crate) fn is_due(read: &GetAttributesResponse, every: Duration) -> Option<bool> {
    let (since, today) = (since(read)?, today());
    (since <= today.saturating_add(CLOCKS_APART)).then(|| today >= after(since, every))
}

fn after(date: i64, time: Duration) -> i64 {
    date.saturating_add(i64::try_from(time.as_secs()).unwrap_or(i64::MAX))
}

/// The dates that end the protection a key gives, of those in `read`. The
/// *Protect Stop Date* is nothing to a key that only reads what others
/// protected, as a public key that verifies.
pub(crate) fn ends(read: &GetAttributesResponse) -> Vec<(Tag, i64)> {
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

pub(crate) const ENDS: [Tag; 2] = [Tag::ProtectStopDate, Tag::DeactivationDate];

/// Whether the key *Re-key* makes of `who`, with the attributes `read`,
/// could protect data, by the dates KMIP says it gets (2.1 §6.1.46 and
/// §6.1.47): those of the old key, moved with an *Offset* as far as its
/// *Activation Date* (but the *Protect Stop Date* of a pair, which only
/// *Re-key* moves).
fn lasts(
    read: &GetAttributesResponse,
    pair: bool,
    offset: Option<u32>,
    who: &str,
) -> Result<(), KeyError> {
    if let Some(tag) = unread(read, &ENDS) {
        return Err(KeyError::NotKnown(format!(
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
            return Err(KeyError::Expired(format!(
                "the {} of {who} is {end} (seconds since 1970), and Re-key gives it to the new key, which could not protect data: make a new key instead",
                tag.name()
            )));
        }
    }
    Ok(())
}

/// Whether the key `who`, with the attributes `read`, is what `recipe` says:
/// its type (`wanted`: of a pair, which of the two keys), algorithm, length
/// and usage mask, as far as the recipe says them, and the recipe its mark
/// names, if it has one (`place`: where the guard writes it). *Re-key*
/// changes none of them. Nor what keeps a key in the server: one that may
/// leave it, where the recipe says *Sensitive* or not *Extractable*, is not
/// what it says; one of a server that does not say is let be.
pub(crate) fn as_recipe(
    read: &GetAttributesResponse,
    recipe: &Recipe,
    wanted: ObjectType,
    place: PolicyTag,
    version: Version,
    who: &str,
) -> Result<(), KeyError> {
    let object_type = Ttlv::new(Tag::ObjectType, Value::Enumeration(wanted.value()));
    let of_recipe = (recipe.attributes_of(wanted)).filter(|item| is_compared(item));
    for item in std::iter::once(&object_type).chain(of_recipe) {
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
            return Err(KeyError::NotKnown(format!(
                "the server does not say the {} of {who}: nothing is done without knowing that it is what the recipe {:?} says",
                tag.name(),
                recipe.name()
            )));
        };
        if found.value != item.value {
            return Err(KeyError::NotAsRecipe(format!(
                "the {} of {who} is {}, and the recipe {:?} says {}",
                tag.name(),
                names::show(tag, &found.value),
                recipe.name(),
                names::show(tag, &item.value)
            )));
        }
    }
    match marked(read, place) {
        Some(other) if other != recipe.name() => Err(KeyError::NotAsRecipe(format!(
            "the mark of {who} says it was made by the recipe {other:?}, not {:?}",
            recipe.name()
        ))),
        _ => Ok(()),
    }
}

impl Recipe {
    /// For the program `kmipkit`: why the key `id`, with the attributes `read`, is not what
    /// this says, or is not known to be; `None` if it is. Its mark is not looked at.
    #[doc(hidden)]
    pub fn why_not(
        &self,
        id: &Identifier,
        read: &GetAttributesResponse,
        object_type: ObjectType,
        version: Version,
    ) -> Option<String> {
        let who = id.to_string();
        let compared = as_recipe(read, self, object_type, PolicyTag::Off, version, &who);
        compared.err().map(|why| why.to_string())
    }
}

/// Whether a key has to have `item`, of a recipe, to be what it says ([`as_recipe`]).
pub(crate) fn is_compared(item: &Ttlv) -> bool {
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
pub(crate) fn keeps(item: &Ttlv) -> bool {
    matches!(
        (item.tag.known(), &item.value),
        (Some(Tag::Sensitive), Value::Boolean(true))
            | (Some(Tag::Extractable), Value::Boolean(false))
    )
}

/// The recipe the mark in `read` names.
pub(crate) fn marked(read: &GetAttributesResponse, place: PolicyTag) -> Option<String> {
    let (_, recipe) = tag::of(&read.attributes, place).and_then(tag::parse)?;
    recipe
}

/// The type of the keys a recipe makes that have their name moved: of a
/// pair, that of the private key.
pub(crate) fn kind_of(recipe: &Recipe) -> ObjectType {
    match recipe.makes() {
        Makes::Object(object_type) => object_type,
        Makes::KeyPair => ObjectType::PrivateKey,
    }
}

/// Whether [`Guard::rotate_if_due`], without an *Offset*, would rotate the
/// *Active* key with the attributes `read`; `None` if it would fail for
/// something that is not known.
pub(crate) fn would_rotate(
    read: &GetAttributesResponse,
    recipe: &Recipe,
    every: Duration,
    place: PolicyTag,
    version: Version,
) -> Option<bool> {
    let pair = recipe.makes() == Makes::KeyPair;
    let same = as_recipe(read, recipe, kind_of(recipe), place, version, "it");
    match same.and_then(|()| lasts(read, pair, None, "it")) {
        Ok(()) => is_due(read, every),
        Err(KeyError::NotKnown(_)) => None,
        Err(_) => Some(false),
    }
}

/// What has to be read of a key to know whether it can be rotated, besides
/// its mark.
pub(crate) const TO_ROTATE: [Tag; 12] = [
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
fn link_to(attribute: &mut Attribute) -> Option<&mut Identifier> {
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
pub(crate) fn linked(id: String, of: &Identifier) -> Identifier {
    match of {
        Identifier::Reference(_) => Identifier::Reference(id),
        _ => Identifier::Id(id),
    }
}

/// The public key of the private key `id`, which has `attributes`.
pub(crate) fn public_key(id: &Identifier, attributes: &[Attribute]) -> Option<Identifier> {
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
pub(crate) fn private_key(id: &Identifier, attributes: &[Attribute]) -> Option<Identifier> {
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
fn named_by(to: &Identifier, of: &Identifier) -> Identifier {
    match to {
        Identifier::Id(id) | Identifier::Reference(id) => linked(id.clone(), of),
        other => other.clone(),
    }
}

/// Its names.
pub(crate) fn names_in(attributes: &[Attribute]) -> Vec<String> {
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
pub(crate) async fn search(
    client: &mut AnyClient<'_>,
    name: &str,
    wanted: State,
    kind: Option<ObjectType>,
    also: &[AttributeReference],
) -> Result<(Vec<(Identifier, GetAttributesResponse)>, bool), KeyError> {
    let mut attributes = vec![
        Attribute::Name(Name::new(name)),
        Attribute::State(wanted.into()),
    ];
    attributes.extend(kind.map(|kind| Attribute::ObjectType(kind.into())));
    let (found, part) = client.two(&attributes).await?;
    let more = found.total.is_some_and(|count| count > 1);
    if let Some(why) = part {
        if found.ids.is_empty() {
            return Err(KeyError::NotKnown(format!(
                "the server says it found a {} key named {name:?}, and does not say which",
                wanted.name()
            )));
        }
        if !more {
            return Err(KeyError::NotKnown(format!(
                "whether only one {} key is named {name:?}: {why}",
                wanted.name()
            )));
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
        let read = client.attributes(&id, asked).await?;
        if !names_in(&read.attributes).iter().any(|found| found == name)
            || state(&read.attributes) != Some(wanted)
        {
            return Err(KeyError::NotKnown(format!(
                "the server found {id} for the {} key named {name:?}, and its attributes do not say so",
                wanted.name()
            )));
        }
        keys.push((id, read));
    }
    Ok((keys, more))
}

/// [`search`], for who goes on from what it gives: an error if there is
/// another key that is not among them.
pub(crate) async fn search_all(
    client: &mut AnyClient<'_>,
    name: &str,
    wanted: State,
    kind: Option<ObjectType>,
    also: &[AttributeReference],
) -> Result<Vec<(Identifier, GetAttributesResponse)>, KeyError> {
    match search(client, name, wanted, kind, also).await? {
        (keys, true) if keys.len() < 2 => Err(KeyError::several(
            format!(
                "the server says that more than one {} key is named {name:?}, and gives only {}",
                wanted.name(),
                keys[0].0
            ),
            vec![keys[0].0.clone()],
        )),
        (keys, _) => Ok(keys),
    }
}

/// The one *Active* key named `name`, and `also` of its attributes.
pub(crate) async fn find(
    client: &mut AnyClient<'_>,
    name: &str,
    also: &[AttributeReference],
) -> Result<(Identifier, GetAttributesResponse), KeyError> {
    let (mut keys, more) = search(client, name, State::Active, None, also).await?;
    if keys.len() > 1 || more {
        let ids: Vec<String> = keys.iter().map(|(id, _)| id.to_string()).collect();
        return Err(KeyError::several(
            format!(
                "more than one Active key is named {name:?} ({}...): the library does not choose one",
                ids.join(", ")
            ),
            keys.into_iter().map(|(id, _)| id).collect(),
        ));
    }
    if let Some(key) = keys.pop() {
        return Ok(key);
    }
    // Only to say more: a failure here changes nothing.
    let waiting = search(client, name, State::PreActive, None, &[]).await;
    let waiting = waiting.ok().and_then(|(keys, _)| keys.into_iter().next());
    Err(KeyError::NotFound(match waiting {
        Some((id, _)) => format!(
            "no Active key is named {name:?}; {id} is, and it is Pre-Active: it was just made and the program has not activated it, or it waits for the Offset of a rotation, or a rotation stopped before activating it"
        ),
        None => format!("no Active key is named {name:?}"),
    }))
}

/// What [`Guard::key`] gives.
pub(crate) async fn key(client: &mut AnyClient<'_>, name: &str) -> Result<Identifier, KeyError> {
    find(client, name, &[]).await.map(|(id, _)| id)
}

/// A key that *Re-key* can make a new one of.
struct InUse {
    key: Created,
    read: GetAttributesResponse,
    /// The names of its public key, if it has one.
    public_names: Vec<String>,
}

/// Whether `recipe` makes a key pair; an error, with `why`, if it makes
/// neither that nor a symmetric key.
pub(crate) fn is_pair(recipe: &Recipe, why: &str) -> Result<bool, KeyError> {
    match recipe.makes() {
        Makes::Object(ObjectType::SymmetricKey) => Ok(false),
        Makes::KeyPair => Ok(true),
        Makes::Object(other) => Err(KeyError::Client(Error::Refused(format!(
            "the recipe {:?} makes a {}, {why}",
            recipe.name(),
            other.name()
        )))),
    }
}

/// What is read of a key to compare it with a recipe: its mark and its links
/// too.
pub(crate) fn to_compare() -> Vec<AttributeReference> {
    TO_ROTATE
        .into_iter()
        .chain([
            Tag::Link,
            Tag::PublicKeyLink,
            Tag::PrivateKeyLink,
            Tag::ReplacementObjectLink,
            Tag::ReplacedObjectLink,
        ])
        .map(Into::into)
        .chain(tag::PLACES.into_iter().filter_map(tag::reference))
        .collect()
}

/// The key named `name`, if *Re-key* can make of it what `recipe` says.
async fn in_use(
    client: &mut AnyClient<'_>,
    recipe: &Recipe,
    name: &str,
    place: PolicyTag,
    offset: Option<u32>,
) -> Result<InUse, KeyError> {
    let pair = is_pair(recipe, "which KMIP has no operation to rotate")?;
    let (id, read) = find(client, name, &to_compare()).await?;
    let who = format!("{id}, named {name:?},");
    let kind = kind_of(recipe);
    as_recipe(&read, recipe, kind, place, client.version(), &who)?;
    lasts(&read, pair, offset, &who)?;
    let key = Created {
        public_key: public_key(&id, &read.attributes).filter(|_| pair),
        unique_identifier: id,
    };
    if pair && key.public_key.is_none() {
        return Err(KeyError::NotKnown(format!(
            "the server does not say which is the public key of {who} and both are replaced: nothing is done without knowing that it is what the recipe {:?} says",
            recipe.name()
        )));
    }
    let mut public_names = Vec::new();
    if let Some(public) = &key.public_key {
        let read = client.attributes(public, to_compare()).await?;
        let who = format!("{public}, the public key of {name:?},");
        let kind = ObjectType::PublicKey;
        as_recipe(&read, recipe, kind, place, client.version(), &who)?;
        lasts(&read, pair, offset, &who)?;
        public_names = names_in(&read.attributes);
    }
    Ok(InUse {
        key,
        read,
        public_names,
    })
}

/// What a new key has to be.
pub(crate) struct Wanted<'a> {
    pub(crate) recipe: &'a Recipe,
    pub(crate) mark: Option<(PolicyTag, Attribute)>,
    /// Whether it waits for its *Offset* to be *Active*.
    pub(crate) waits: bool,
    pub(crate) every: Option<Duration>,
}

impl Guard {
    /// The key in use named `name`: the one *Active* object with that
    /// *Name*. Of a key pair made by [`create_key`](Guard::create_key), the
    /// private key is found by its name and the public key by that name with
    /// [`PUBLIC_SUFFIX`](crate::PUBLIC_SUFFIX). Nothing is kept: asked
    /// again, it finds the key of a rotation.
    ///
    /// A program that encrypts keeps, with the data, the identifier
    /// *Encrypt* answers with: after a rotation the name leads to another
    /// key.
    ///
    /// Fails if there is none ([`KeyError::NotFound`], which names a
    /// *Pre-Active* key with that name if there is one) or more than one
    /// ([`KeyError::Several`]): the library never chooses.
    /// [`create_key`](Guard::create_key) does not activate what it makes:
    /// the program does, with `Client::activate`.
    pub fn key(&self, client: &mut Client, name: &str) -> Result<Identifier, KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(key(client, name));
        client.ended(ended)
    }

    /// [`key`](Guard::key), with the asynchronous client.
    #[cfg(feature = "tokio")]
    pub async fn key_async(
        &self,
        client: &mut kmipkit::aio::Client,
        name: &str,
    ) -> Result<Identifier, KeyError> {
        let client = &mut AnyClient::of_async(client);
        let ended = key(client, name).await;
        client.ended(ended)
    }

    /// Replaces the key in use named `name`, made by the recipe `recipe`,
    /// with a new one of the same kind: *Re-key*, or *Re-key Key Pair* for a
    /// key pair, named by its private key. The server moves the name to the
    /// new key. The new key is left *Active* (activated if the server did
    /// not, unless the options give an *Offset*), with the mark of the
    /// policies in force. The old one is left as the server leaves it,
    /// neither revoked nor destroyed: what was encrypted with it needs it.
    ///
    /// Fails before anything changes if the recipe is not of a policy in
    /// force; if there is not one *Active* key with that name; if its type,
    /// algorithm, length or usage mask is not the recipe's, or is not known;
    /// if the recipe says *Sensitive* or not *Extractable* and the server that
    /// the key is not so;
    /// if its mark names another recipe (a key without a mark, or with one
    /// that names none, is compared only by its attributes); or if the new
    /// key could not protect data, for the dates *Re-key* gives it; of a pair,
    /// both keys are looked at, so the server has to say which the public one
    /// is. Each is a
    /// [`KeyError`]. Once the new key is made it does not fail: what goes
    /// wrong then is in [`Rotated::problems`]. **Look at them**: with
    /// [`NameNotMoved`](RotationProblemKind::NameNotMoved), say, the new key
    /// is not the one the name leads to.
    ///
    /// If *Re-key* itself fails, and not because the server or the hook
    /// refused it (the connection was lost, a timeout, an answer that is
    /// *Pending* or cannot be read), the server may have done it: ask
    /// [`key`](Guard::key) before rotating again. And rotate a key from one
    /// place: KMIP has no conditional request, so two programs that rotate
    /// one key at once may replace it twice, or leave one of them with the
    /// error of a key that is no longer in use.
    pub fn rotate(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Rotated, KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(self.rotated(client, recipe, name, options));
        client.ended(ended)
    }

    /// [`rotate`](Guard::rotate), with the asynchronous client. A future
    /// dropped before it ends may leave the key rotated. Its identifier is
    /// given to [`on_new_key`](Guard::on_new_key) if the server had answered
    /// it. Without that, [`key`](Guard::key) finds the new key if it is *Active*;
    /// if the server left it *Pre-Active* and it was not activated yet, the
    /// error of `key` has its identifier, and the program activates it. Its
    /// mark may be the old key's. Of a key pair, the private key is
    /// activated first: the public key that `key` gives with it, or that is
    /// linked to the one in its error, may still be *Pre-Active*, and the
    /// program activates it too.
    #[cfg(feature = "tokio")]
    pub async fn rotate_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Rotated, KeyError> {
        let client = &mut AnyClient::of_async(client);
        let ended = self.rotated(client, recipe, name, options).await;
        client.ended(ended)
    }

    /// [`rotate`](Guard::rotate), only if the key is older than the
    /// recipe's `rotate_every`; `None` if it is not. A recipe without
    /// `rotate_every` is never due, and nothing is sent.
    ///
    /// The age is counted from the later of the key's *Initial Date* and
    /// *Activation Date*, which are of the server's clock, to the time of
    /// this machine's clock: a clock that is wrong rotates early or late.
    /// Fails with [`KeyError::NotKnown`] if the server does not say the
    /// dates, or they are more than five minutes in the future.
    /// Nothing calls this by itself: a program does, when it wants, from one
    /// place.
    pub fn rotate_if_due(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Option<Rotated>, KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(self.rotated_if_due(client, recipe, name, options));
        client.ended(ended)
    }

    /// [`rotate_if_due`](Guard::rotate_if_due), with the asynchronous
    /// client.
    #[cfg(feature = "tokio")]
    pub async fn rotate_if_due_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Option<Rotated>, KeyError> {
        let client = &mut AnyClient::of_async(client);
        let ended = self.rotated_if_due(client, recipe, name, options).await;
        client.ended(ended)
    }

    pub(crate) async fn rotated(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Rotated, KeyError> {
        let (recipe, mark) = self.recipe(recipe)?;
        let key = in_use(client, &recipe, name, self.tag(), options.offset).await?;
        self.replace(client, &recipe, name, key, mark, options)
            .await
    }

    pub(crate) async fn rotated_if_due(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &str,
        name: &str,
        options: RotateOptions,
    ) -> Result<Option<Rotated>, KeyError> {
        let (recipe, mark) = self.recipe(recipe)?;
        let Some(every) = recipe.rotate_every() else {
            return Ok(None);
        };
        let key = in_use(client, &recipe, name, self.tag(), options.offset).await?;
        match is_due(&key.read, every) {
            Some(false) => Ok(None),
            Some(true) => self
                .replace(client, &recipe, name, key, mark, options)
                .await
                .map(Some),
            None => Err(KeyError::NotKnown(format!(
                "since when {}, named {name:?}, is in use cannot be known: the server does not say its Initial Date, its Activation Date cannot be read, or one of them is in the future by this machine's clock",
                key.key.unique_identifier
            ))),
        }
    }

    /// Sends the *Re-key* of `old`, then finishes the new key. After the
    /// first request nothing returns early.
    async fn replace(
        &self,
        client: &mut AnyClient<'_>,
        recipe: &Recipe,
        name: &str,
        old: InUse,
        mark: Option<(PolicyTag, Attribute)>,
        options: RotateOptions,
    ) -> Result<Rotated, KeyError> {
        let replaced = old.key;
        let id = Some(replaced.unique_identifier.clone());
        let pair = recipe.makes() == Makes::KeyPair;
        let created = if pair {
            let pair = client
                .send(&ReKeyKeyPairRequest::default().with(|made| {
                    made.private_key_unique_identifier = id;
                    made.offset = options.offset;
                }))
                .await?;
            Created {
                unique_identifier: pair.private_key_unique_identifier,
                public_key: Some(pair.public_key_unique_identifier),
            }
        } else {
            let key = client
                .send(&ReKeyRequest::default().with(|made| {
                    made.unique_identifier = id;
                    made.offset = options.offset;
                }))
                .await?;
            Created {
                unique_identifier: key.unique_identifier,
                public_key: None,
            }
        };
        self.tell_new_key(name, &created);
        let wanted = Wanted {
            recipe,
            mark,
            waits: options.offset.is_some_and(|seconds| seconds > 0),
            every: recipe.rotate_every(),
        };
        let mut rotated = Rotated {
            created,
            state: None,
            public_state: None,
            replaced,
            replaced_state: None,
            replaced_public_state: None,
            problems: Vec::new(),
        };
        let problems = &mut rotated.problems;
        let (new, old_key) = (&rotated.created, &rotated.replaced);
        let ids = |key: &Created| {
            let ids = std::iter::once(&key.unique_identifier).chain(&key.public_key);
            ids.map(Identifier::to_string).collect::<Vec<_>>()
        };
        let before = ids(old_key);
        if let Some(same) = ids(new).into_iter().find(|id| before.contains(id)) {
            // To finish it would be to write on the key that has the data.
            problems.push(RotationProblem {
                kind: RotationProblemKind::NotAsRecipe,
                message: format!(
                    "the server said that the new key is {same}, which is the one to replace: there may be no new key"
                ),
            });
            on_one_line(problems);
            return Ok(rotated);
        }
        let names = [name.to_string()];
        let (id, kind) = (&new.unique_identifier, kind_of(recipe));
        rotated.state = self
            .finish(client, id, kind, &names, &wanted, problems)
            .await;
        if let Some(id) = &new.public_key {
            let (kind, names) = (ObjectType::PublicKey, &old.public_names);
            rotated.public_state = self
                .finish(client, id, kind, names, &wanted, problems)
                .await;
        }
        let id = &rotated.replaced.unique_identifier;
        rotated.replaced_state = left(client, id, wanted.waits, &names, problems).await;
        if let Some(id) = &rotated.replaced.public_key {
            let names = &old.public_names;
            rotated.replaced_public_state = left(client, id, wanted.waits, names, problems).await;
        }
        on_one_line(problems);
        Ok(rotated)
    }

    /// Leaves the new key `id`, if it is what the recipe says, *Active*,
    /// unless it waits for its *Offset*, and with the mark; and looks at whether it has the `names` of the old
    /// one, and dates that let it be used. Its state.
    pub(crate) async fn finish(
        &self,
        client: &mut AnyClient<'_>,
        id: &Identifier,
        kind: ObjectType,
        names: &[String],
        wanted: &Wanted<'_>,
        problems: &mut Vec<RotationProblem>,
    ) -> Option<State> {
        use RotationProblemKind::{Dates, NameNotMoved, NotActive, NotAsRecipe, Unread};
        let mut problem = |kind, message| problems.push(RotationProblem { kind, message });
        let mark = wanted.mark.as_ref();
        let place = mark.and_then(|(tag, _)| tag::reference(*tag));
        let asked = TO_ROTATE.into_iter().map(Into::into).chain(place);
        let read = match client.attributes(id, asked).await {
            Ok(read) => read,
            Err(error) => {
                problem(
                    Unread,
                    format!("the new key {id} could not be read: {error}"),
                );
                if let Some((_, mark)) = mark {
                    self.not_marked(id, mark, "it could not be read", problems);
                }
                return None;
            }
        };
        let has: HashSet<String> = names_in(&read.attributes).into_iter().collect();
        let without: Vec<&String> = names.iter().filter(|name| !has.contains(*name)).collect();
        if !without.is_empty() {
            match unread(&read, &[Tag::Name]) {
                Some(_) => problem(
                    Unread,
                    format!(
                        "the names of the new key {id} cannot be read: {without:?} may not be its"
                    ),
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
        let (recipe, version) = (wanted.recipe, client.version());
        let who = format!("the new key {id}");
        if let Err(why) = as_recipe(&read, recipe, kind, self.tag(), version, &who) {
            // It is neither put in use nor said to be of the policies.
            match why {
                KeyError::NotAsRecipe(why) => problem(NotAsRecipe, why),
                other => problem(Unread, other.to_string()),
            }
            if let Some((_, mark)) = mark {
                let why = "it is not known to be what the recipe says";
                self.not_marked(id, mark, why, problems);
            }
            return now;
        }
        if now == Some(State::PreActive) && !wanted.waits {
            let request =
                ActivateRequest::default().with(|made| made.unique_identifier = Some(id.clone()));
            // Asked again: it may say it did, and not have done it.
            let activated = match client.send(&request).await {
                Ok(_) => client.attributes(id, [Tag::State.into()]).await,
                Err(error) => Err(error),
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
        if let Some((tag, mark)) = mark
            && let Err(why) = write_mark(client, id, *tag, mark, &read).await
        {
            self.not_marked(id, mark, &why, problems);
        }
        now
    }

    /// Reports that the new key `id` does not have the mark of the policies
    /// in force.
    fn not_marked(
        &self,
        id: &Identifier,
        mark: &Attribute,
        why: &str,
        problems: &mut Vec<RotationProblem>,
    ) {
        let name = mark.tag().known().map_or("", Tag::name);
        let message = format!(
            "the new key {id} was not marked with the policies in force, in its {name}: {why}"
        );
        let (policy, listener) = {
            let state = self.read();
            (state.policy.name().to_string(), state.listener.clone())
        };
        let finding = Finding {
            policy,
            rule: String::new(),
            kind: FindingKind::NotMarked,
            operation: Some(spec::Operation::ModifyAttribute),
            message: message.clone(),
            enforced: true,
        };
        report(finding, listener.as_ref());
        problems.push(RotationProblem {
            kind: RotationProblemKind::NotMarked,
            message,
        });
    }
}

/// The state the server left the replaced key `id` in. With an *Offset*
/// (`waits`) it has to be *Active*. It must not have the names `taken` from
/// it.
pub(crate) async fn left(
    client: &mut AnyClient<'_>,
    id: &Identifier,
    waits: bool,
    taken: &[String],
    problems: &mut Vec<RotationProblem>,
) -> Option<State> {
    let asked = [Tag::State.into(), Tag::Name.into()];
    let read = client.attributes(id, asked).await;
    if let Ok(read) = &read {
        let mut has = names_in(&read.attributes);
        let its: HashSet<&String> = taken.iter().collect();
        has.retain(|name| its.contains(name));
        if !has.is_empty() {
            problems.push(RotationProblem {
                kind: RotationProblemKind::NameNotMoved,
                message: format!(
                    "the replaced key {id} is still named {has:?}: the server did not take the name from it"
                ),
            });
        } else if !taken.is_empty() && unread(read, &[Tag::Name]).is_some() {
            problems.push(RotationProblem {
                kind: RotationProblemKind::Unread,
                message: format!(
                    "the names of the replaced key {id} cannot be read: it may still be named {taken:?}"
                ),
            });
        }
    }
    let found = read.as_ref().ok().and_then(|read| state(&read.attributes));
    let (kind, message) = match (read, found) {
        (Err(error), _) => (
            RotationProblemKind::Unread,
            format!("the state of the replaced key {id} could not be read: {error}"),
        ),
        (Ok(_), None) => (
            RotationProblemKind::Unread,
            format!("the server does not say the state of the replaced key {id}"),
        ),
        (Ok(_), Some(state)) if waits && state != State::Active => (
            RotationProblemKind::ReplacedNotActive,
            format!(
                "the server did not leave the replaced key {id} Active: no key protects data until the Offset passes"
            ),
        ),
        _ => return found,
    };
    problems.push(RotationProblem { kind, message });
    found
}

/// Writes `mark` on `id`, whose attributes in that place are `read`: over
/// the one *Re-key* copied, or as one more. Never over the program's own.
async fn write_mark(
    client: &mut AnyClient<'_>,
    id: &Identifier,
    place: PolicyTag,
    mark: &Attribute,
    read: &GetAttributesResponse,
) -> Result<(), String> {
    if read
        .unread_attributes
        .iter()
        .any(|item| item.tag == mark.tag())
    {
        return Err("the one it has cannot be read".to_string());
    }
    let mut there = read
        .attributes
        .iter()
        .filter(|attribute| attribute.tag() == mark.tag());
    let copied = there
        .clone()
        .find(|attribute| tag::text_in(attribute).is_some());
    let id = Some(id.clone());
    let new_attribute = mark.clone();
    let result = match copied {
        Some(copied) if copied == mark => return Ok(()),
        Some(copied) => client
            .send(&ModifyAttributeRequest::new(new_attribute).with(|made| {
                made.unique_identifier = id;
                made.current_attribute = Some(copied.clone());
            }))
            .await
            .map(drop),
        // An object has one Description.
        None if place == PolicyTag::Description && there.next().is_some() => {
            return Err("it has one of the program's".to_string());
        }
        None => client
            .send(&AddAttributeRequest::new(new_attribute).with(|made| made.unique_identifier = id))
            .await
            .map(drop),
    };
    result.map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_names_the_object_as_the_one_that_has_it() {
        // As KMIP 3.0 writes it, whatever the server names its objects by.
        let link = || Identifier::Reference("7".into());
        for id in [Identifier::Id as fn(String) -> _, Identifier::Reference] {
            let (of, to) = (id("1".into()), Some(id("7".into())));
            assert_eq!(public_key(&of, &[Attribute::PublicKeyLink(link())]), to);
            assert_eq!(private_key(&of, &[Attribute::PrivateKeyLink(link())]), to);
        }
    }
}
