//! Keys by name, and their rotation (decision 0039). Nothing here destroys or
//! revokes a key; and once *Re-key* is done, no later failure
//! hides the identifier of the new key.

use std::collections::HashSet;
use std::fmt;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use kmipkit::client::rotation::{self as shared, Asks, KeyProblem, KeyProblemKind, Stop, Why};
use kmipkit::client::{CallOptions, Interrupted, Left, UnreadableAttributes, may_have_been_done};
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::{
    AddAttributeRequest, AttributeReference, DecryptRequest, DecryptResponse, EncryptRequest,
    EncryptResponse, GetAttributesResponse, ModifyAttributeRequest, Operation,
};
use kmipkit::protocol::{self, Identifier};
use kmipkit::spec::{self, Enumeration, LinkType, ObjectType, ResultStatus, State, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version};

pub(crate) use kmipkit::client::rotation::{
    ENDS, TO_ROTATE, date, ends, is_compared, keeps, linked, names_in, private_key, public_key,
    state, today, unread,
};

use crate::inventory::Within;
use crate::migration::links;
use crate::names::one_line;
use crate::steps::{Mail, SendFailure};
use crate::{Created, Finding, FindingKind, Guard, Makes, PolicyTag, Recipe, report, tag};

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

impl From<Why> for KeyError {
    fn from(why: Why) -> KeyError {
        match why {
            Why::NotFound(text) => KeyError::NotFound(text),
            Why::Several(text, ids) => KeyError::several(text, ids),
            Why::NotKnown(text) => KeyError::NotKnown(text),
            Why::Expired(text) => KeyError::Expired(text),
            Why::NotSame(text) => KeyError::NotAsRecipe(text),
        }
    }
}

impl From<Stop<Failed>> for KeyError {
    fn from(stop: Stop<Failed>) -> KeyError {
        match stop {
            Stop::Why(why) => why.into(),
            Stop::Failed(failed) => failed.into(),
        }
    }
}

impl From<KeyProblem> for RotationProblem {
    fn from(problem: KeyProblem) -> RotationProblem {
        RotationProblem {
            kind: match problem.kind {
                KeyProblemKind::NameNotMoved => RotationProblemKind::NameNotMoved,
                KeyProblemKind::NotActive => RotationProblemKind::NotActive,
                KeyProblemKind::Dates => RotationProblemKind::Dates,
                KeyProblemKind::NotAsReplaced => RotationProblemKind::NotAsRecipe,
                // `Unread`, and none that is new without this being told.
                _ => RotationProblemKind::Unread,
            },
            message: problem.message,
        }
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

    /// Whether it did not leave, because the connection where its key was looked at is lost.
    fn did_not_leave(&self) -> bool {
        let nothing_was_sent = match self {
            Failed::Here(error) => error.nothing_was_sent(),
            Failed::There(_, why) => why.nothing_was_sent,
            Failed::Over(_) => false,
        };
        nothing_was_sent && self.lost()
    }

    /// Whether the key is looked at again for it, and it is sent again: a few times.
    pub(crate) fn looks_again(&self, looked: &mut usize) -> bool {
        let again = self.did_not_leave() && *looked < LOOKS;
        *looked += usize::from(again);
        again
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
    pub(crate) on: On,
    /// The key that the new one that is looked at took the place of, in a rotation.
    replaced: Option<String>,
    /// How long the procedure may ask for more, if it has a limit.
    pub(crate) within: Option<Within>,
}

/// Where what is asked for goes. What changes a key goes on the connection that there is,
/// always. The client of another language does only that, for what is sent *once*.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum On {
    /// A connection that may be new.
    Any,
    /// The same, until the first answer: what follows goes where that one came from.
    First,
    /// The connection that there is, or nowhere.
    This,
    /// That of the *Re-key*; and once it is lost, as `Any`.
    ReKey,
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
            on: On::Any,
            replaced: None,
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
        options.once = shared::only_once(O::OPERATION);
        if let Some(why) = self.within.as_ref().and_then(Within::over) {
            return Err(Failed::Over(why));
        }
        let changes = shared::only_there(O::OPERATION);
        let stays = changes || matches!(self.on, On::This | On::ReKey);
        let mut answer = self.exchange(request, options.clone(), stays).await;
        let lost = matches!(&answer, Err(Failed::Here(why)) if why.is_connection_failure());
        match self.on {
            On::First if answer.is_ok() => self.on = On::This,
            On::ReKey if lost => {
                self.on = On::Any;
                if !changes {
                    answer = self.exchange(request, options, false).await;
                }
            }
            _ => {}
        }
        answer
    }

    async fn exchange<O: Operation>(
        &mut self,
        request: &O,
        mut options: CallOptions,
        stays: bool,
    ) -> Result<O::Response, Failed> {
        match &self.over {
            Over::Sync(client) if stays => client.stays(&mut options),
            #[cfg(feature = "tokio")]
            Over::Async(client) if stays => client.stays(&mut options),
            _ => {}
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

    /// [`shared::attributes`].
    pub(crate) async fn attributes(
        &mut self,
        id: &Identifier,
        wanted: impl IntoIterator<Item = AttributeReference>,
    ) -> Result<GetAttributesResponse, Failed> {
        shared::attributes(self, id, wanted).await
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

impl Asks for AnyClient<'_> {
    type Failed = Failed;

    fn version(&self) -> Version {
        self.version()
    }

    async fn ask_for<O: Operation>(&mut self, request: &O) -> Result<O::Response, Failed> {
        self.send(request).await
    }

    fn is_lost(failed: &Failed) -> bool {
        failed.lost()
    }

    fn is_read_again(failed: &Failed) -> bool {
        failed.did_not_leave()
    }

    fn to_prove(&self) -> &'static [Tag] {
        match self.replaced {
            Some(_) => &[Tag::Link, Tag::ReplacedObjectLink],
            None => &[],
        }
    }

    fn is_made(&self, read: &GetAttributesResponse, named: bool) -> bool {
        let Some(old) = &self.replaced else {
            return true;
        };
        let replaced = || links(read, LinkType::ReplacedObjectLink);
        self.on == On::ReKey || named || replaced().contains(old)
    }
}

/// Which key it is, of those that an identifier names in several servers: when it was made,
/// and its names.
pub(crate) fn which(read: &GetAttributesResponse) -> (Option<i64>, HashSet<String>) {
    let names = names_in(&read.attributes).into_iter().collect();
    (date(read, Tag::InitialDate), names)
}

/// The result of a procedure run with [`AnyClient::of`].
pub(crate) fn now<F: Future>(procedure: F) -> F::Output {
    match pin!(procedure).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => unreachable!("the synchronous client does not wait"),
    }
}

/// How many times a key is looked at again because the connection is lost.
pub(crate) const LOOKS: usize = 2;

/// How far ahead of this machine's clock a date of the server may be.
const CLOCKS_APART: i64 = 300;

/// Whether the key with the attributes `read` is older than `every`, by the
/// server's dates and this machine's clock; `None` if they do not say, or
/// are in the future, which one of the two clocks has wrong.
pub(crate) fn is_due(read: &GetAttributesResponse, every: Duration) -> Option<bool> {
    let (since, today) = (shared::since(read)?, today());
    (since <= today.saturating_add(CLOCKS_APART)).then(|| today >= shared::after(since, every))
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
    Ok(compared(read, recipe, wanted, place, version, who)?)
}

fn compared(
    read: &GetAttributesResponse,
    recipe: &Recipe,
    wanted: ObjectType,
    place: PolicyTag,
    version: Version,
    who: &str,
) -> Result<(), Why> {
    let object_type = Ttlv::new(Tag::ObjectType, Value::Enumeration(wanted.value()));
    let of_recipe = (recipe.attributes_of(wanted)).filter(|item| is_compared(item));
    let all = std::iter::once(&object_type).chain(of_recipe);
    let of = format!("the recipe {:?}", recipe.name());
    shared::same(read, all, (&of, "says"), version, who)?;
    match marked(read, place) {
        Some(other) if other != recipe.name() => Err(Why::NotSame(format!(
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
        let same = as_recipe(read, self, object_type, PolicyTag::Off, version, &who);
        same.err().map(|why| why.to_string())
    }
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
    let same = compared(read, recipe, kind_of(recipe), place, version, "it");
    match same.and_then(|()| shared::lasts(read, pair, None, "it")) {
        Ok(()) => is_due(read, every),
        Err(Why::NotKnown(_)) => None,
        Err(_) => Some(false),
    }
}

/// [`shared::find`].
pub(crate) async fn find(
    client: &mut AnyClient<'_>,
    name: &str,
    also: &[AttributeReference],
) -> Result<(Identifier, GetAttributesResponse), KeyError> {
    Ok(shared::find(client, name, also).await?)
}

/// [`shared::search`], for who goes on from what it gives: an error if there is
/// another key that is not among them.
pub(crate) async fn search_all(
    client: &mut AnyClient<'_>,
    name: &str,
    wanted: State,
    kind: Option<ObjectType>,
    also: &[AttributeReference],
) -> Result<Vec<(Identifier, GetAttributesResponse)>, KeyError> {
    match shared::search(client, name, wanted, kind, also).await? {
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
async fn look(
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
    shared::lasts(&read, pair, offset, &who)?;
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
        shared::lasts(&read, pair, offset, &who)?;
        public_names = names_in(&read.attributes);
    }
    Ok(InUse {
        key,
        read,
        public_names,
    })
}

/// Why nothing is done: the name passed to another key than the one that was listed.
pub(crate) fn another_now(name: &str, now: &str, listed: &str) -> KeyError {
    KeyError::NotAsRecipe(format!(
        "the key named {name:?} is {now} now, and not {listed}: nothing is done to either"
    ))
}

/// [`look`], all of it on one connection: if that is lost, again, a few times.
async fn in_use(
    client: &mut AnyClient<'_>,
    recipe: &Recipe,
    name: &str,
    place: PolicyTag,
    offset: Option<u32>,
    looked: &mut usize,
) -> Result<InUse, KeyError> {
    loop {
        client.on = On::First;
        let found = look(client, recipe, name, place, offset).await;
        let had_begun = client.on == On::This;
        client.on = On::Any;
        match found {
            // The client of another language reads on any connection.
            Err(KeyError::Client(why))
                if why.is_connection_failure() && had_begun && *looked < LOOKS =>
            {
                *looked += 1;
            }
            found => return found,
        }
    }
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
    /// The key is replaced on the connection where it was looked at: if that
    /// one is lost before, it is looked at again on the next one, a few times,
    /// and then it fails, with nothing replaced.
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
        let of = (&recipe, name);
        let (old, new) = (self
            .re_keyed(client, of, options.offset, |_| Ok(true))
            .await?)
            .expect("nobody said that it is not due");
        Ok(self.complete(client, of, old, new, mark, options).await)
    }

    /// For the program `kmipkit`: [`rotate`](Guard::rotate), if the key named `name` is still
    /// the one that was listed, `id`. It is looked at just before it is replaced.
    #[doc(hidden)]
    pub fn rotate_listed(
        &self,
        client: &mut Client,
        recipe: &str,
        (name, id): (&str, &str),
        options: RotateOptions,
    ) -> Result<Rotated, KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(async {
            let (recipe, mark) = self.recipe(recipe)?;
            let of = (&recipe, name);
            let is_it = |key: &InUse| match key.key.unique_identifier.to_string() {
                now if now == id => Ok(true),
                now => Err(another_now(name, &now, id)),
            };
            let (old, new) =
                (self.re_keyed(client, of, options.offset, is_it).await?).expect("it is that one");
            Ok(self.complete(client, of, old, new, mark, options).await)
        });
        client.ended(ended)
    }

    /// The key in use, and the one that *Re-key* made of it, if `goes` says so of the first.
    /// It is looked at on the connection that replaces it: if that one is lost before, again.
    async fn re_keyed(
        &self,
        client: &mut AnyClient<'_>,
        (recipe, name): (&Recipe, &str),
        offset: Option<u32>,
        goes: impl Fn(&InUse) -> Result<bool, KeyError>,
    ) -> Result<Option<(InUse, Created)>, KeyError> {
        let pair = recipe.makes() == Makes::KeyPair;
        let mut looked = 0;
        loop {
            let old = in_use(client, recipe, name, self.tag(), offset, &mut looked).await?;
            if !goes(&old)? {
                return Ok(None);
            }
            match shared::re_key(client, &old.key.unique_identifier, pair, offset).await {
                Ok((unique_identifier, public_key)) => {
                    let created = Created {
                        unique_identifier,
                        public_key,
                    };
                    return Ok(Some((old, created)));
                }
                Err(why) if why.looks_again(&mut looked) => {}
                Err(why) => return Err(why.into()),
            }
        }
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
        let is_due = |key: &InUse| {
            is_due(&key.read, every).ok_or_else(|| {
                KeyError::NotKnown(format!(
                    "since when {}, named {name:?}, is in use cannot be known: the server does not say its Initial Date, its Activation Date cannot be read, or one of them is in the future by this machine's clock",
                    key.key.unique_identifier
                ))
            })
        };
        let of = (&recipe, name);
        match self.re_keyed(client, of, options.offset, is_due).await? {
            Some((old, new)) => Ok(Some(
                self.complete(client, of, old, new, mark, options).await,
            )),
            None => Ok(None),
        }
    }

    /// Finishes the new key `created`, which *Re-key* made of `old`. Nothing here returns
    /// early.
    async fn complete(
        &self,
        client: &mut AnyClient<'_>,
        (recipe, name): (&Recipe, &str),
        old: InUse,
        created: Created,
        mark: Option<(PolicyTag, Attribute)>,
        options: RotateOptions,
    ) -> Rotated {
        let replaced = old.key;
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
        fn ids(key: &Created) -> impl Iterator<Item = &Identifier> {
            std::iter::once(&key.unique_identifier).chain(&key.public_key)
        }
        if let Some(problem) = shared::none_new(ids(new), ids(old_key)) {
            problems.push(problem.into());
            on_one_line(problems);
            return rotated;
        }
        let names = [name.to_string()];
        let (id, kind) = (&new.unique_identifier, kind_of(recipe));
        client.on = On::ReKey;
        client.replaced = Some(old_key.unique_identifier.to_string());
        rotated.state = self
            .finish(client, id, kind, &names, &wanted, problems)
            .await;
        if let Some(id) = &new.public_key {
            let (kind, names) = (ObjectType::PublicKey, &old.public_names);
            client.replaced = old_key.public_key.as_ref().map(ToString::to_string);
            rotated.public_state = self
                .finish(client, id, kind, names, &wanted, problems)
                .await;
        }
        (client.on, client.replaced) = (On::Any, None);
        let id = &rotated.replaced.unique_identifier;
        rotated.replaced_state = left(client, id, wanted.waits, &names, problems).await;
        if let Some(id) = &rotated.replaced.public_key {
            let names = &old.public_names;
            rotated.replaced_public_state = left(client, id, wanted.waits, names, problems).await;
        }
        on_one_line(problems);
        rotated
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
        let mark = wanted.mark.as_ref();
        let of_key = shared::Wanted {
            names,
            waits: wanted.waits,
            every: wanted.every,
            also: mark.and_then(|(tag, _)| tag::reference(*tag)),
        };
        let (recipe, version) = (wanted.recipe, client.version());
        let who = format!("the new key {id}");
        let is_same = |read: &_| compared(read, recipe, kind, self.tag(), version, &who);
        let mut found = Vec::new();
        let end = shared::finish(client, id, &of_key, is_same, &mut found).await;
        problems.extend(found.into_iter().map(RotationProblem::from));
        let Some((tag, mark)) = mark else {
            return end.state;
        };
        // It is not said to be of the policies if it is not known to be.
        let marked = match &end.read {
            None => Err("it could not be read".to_string()),
            Some(_) if !end.same => Err("it is not known to be what the recipe says".to_string()),
            Some(read) => write_mark(client, id, *tag, mark, read).await,
        };
        if let Err(why) = marked {
            self.not_marked(id, mark, &why, problems);
        }
        end.state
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
    let mut found = Vec::new();
    let state = shared::left(client, id, taken, &mut found).await;
    problems.extend(found.into_iter().map(RotationProblem::from));
    if waits && state.is_some_and(|state| state != State::Active) {
        problems.push(RotationProblem {
            kind: RotationProblemKind::ReplacedNotActive,
            message: format!(
                "the server did not leave the replaced key {id} Active: no key protects data until the Offset passes"
            ),
        });
    }
    state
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
