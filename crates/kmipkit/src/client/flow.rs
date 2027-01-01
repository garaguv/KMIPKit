//! What the calls of several requests share: how an object is taken away, by its
//! state and the version, and the objects that a call makes for itself.

use std::future::ready;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use super::{CallOptions, Client, Error, Left, Opens, UnreadableAttributes, may_have_been_done};
use crate::Version;
use crate::logging::{self, log_line};
use crate::pages::{After, Pages};
use crate::protocol::attributes::{Attribute, DeactivationReason, Name, RevocationReason};
use crate::protocol::operations::{
    DeactivateRequest, DestroyRequest, GetAttributesRequest, GetAttributesResponse, LocateRequest,
    Payload, RevokeRequest,
};
use crate::protocol::{self, Enumerated, Identifier, operations};
use crate::spec::{
    DeactivationReasonCode, ObjectType, Operation, ResultReason, RevocationReasonCode, State, Tag,
};

/// Whether `id` is of one object, always the same: a *Name* may pass to another.
pub(crate) fn names_one(id: &Identifier) -> bool {
    matches!(id, Identifier::Id(_) | Identifier::Reference(_))
}

/// The state among the attributes the server gave, if it gave it.
pub(crate) fn state_of(response: &GetAttributesResponse) -> Option<Enumerated<State>> {
    response
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::State(state) => Some(*state),
            _ => None,
        })
}

/// How a request that only reads is sent: an attribute of its answer that cannot be
/// read is set aside (some servers send some that are not as KMIP defines them in
/// every answer).
pub(crate) fn reading(options: &CallOptions) -> CallOptions {
    (options.clone()).unreadable_attributes(UnreadableAttributes::Keep)
}

/// How a request that changes something is sent.
pub(crate) fn once(options: &CallOptions) -> CallOptions {
    CallOptions {
        once: true,
        ..options.clone()
    }
}

/// A client that a call of several requests is written for once: the synchronous
/// one, whose answer is there at once ([`now`]), and the asynchronous one.
pub(crate) trait Sends {
    fn ask<O: operations::Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> impl Future<Output = Result<O::Response, Error>>;

    fn version(&self) -> Version;

    /// Whether two requests may go on one connection.
    fn keeps_connection(&self) -> bool;
}

impl Sends for Client {
    fn ask<O: operations::Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> impl Future<Output = Result<O::Response, Error>> {
        ready(self.send_with(request, options))
    }

    fn version(&self) -> Version {
        self.version()
    }

    fn keeps_connection(&self) -> bool {
        self.keeps_connection()
    }
}

#[cfg(feature = "tokio")]
impl Sends for crate::aio::Client {
    fn ask<O: operations::Operation>(
        &mut self,
        request: &O,
        options: &CallOptions,
    ) -> impl Future<Output = Result<O::Response, Error>> {
        self.send_with(request, options)
    }

    fn version(&self) -> Version {
        self.version()
    }

    fn keeps_connection(&self) -> bool {
        self.core.connection != crate::client::Connection::PerRequest
    }
}

/// The end of a call written for [`Sends`], with the synchronous client.
pub(crate) fn now<F: Future>(call: F) -> F::Output {
    match pin!(call).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => unreachable!("the synchronous client does not wait"),
    }
}

/// How many times a call looks again because the connection it looked at is lost.
pub(crate) const LOOKS: usize = 2;

/// Which connections the request that follows a look may open: none, so that it goes
/// only where the look was; or one, if each request has its own or `looked` too many
/// times.
pub(crate) fn after_a_look(client: &impl Sends, looked: usize) -> Opens {
    match client.keeps_connection() && looked < LOOKS {
        true => Opens::Never,
        false => Opens::Once,
    }
}

/// Whether a request did not leave because there was no connection: it is looked
/// again before it is sent.
pub(crate) fn looks_again(error: &Error, looked: usize) -> bool {
    looked < LOOKS && error.is_connection_failure() && error.nothing_was_sent()
}

/// What takes an object in this state away, in order; `None` of one that is not
/// known. An *Active* one is not destroyed as it is (KMIP 2.1 §6.1.15, KMIP 3.0
/// §6.1.20); a *Compromised* one is (the state model: §4.57, §4.67).
pub(crate) fn to_destroy(
    state: Option<Enumerated<State>>,
    version: Version,
    reason: Option<&RevocationReason>,
) -> Option<Vec<Operation>> {
    Some(match state?.known()? {
        State::Active => vec![ends_with(version, reason), Operation::Destroy],
        State::PreActive | State::Deactivated | State::Compromised => vec![Operation::Destroy],
        State::Destroyed | State::DestroyedCompromised => Vec::new(),
    })
}

/// What takes an *Active* object out of use: in KMIP 3.0 *Revoke* always makes it
/// *Compromised* (§6.1.51), so it is only for a compromise.
fn ends_with(version: Version, reason: Option<&RevocationReason>) -> Operation {
    let compromise = reason.is_some_and(|reason| {
        matches!(
            reason.code,
            Enumerated::Known(
                RevocationReasonCode::KeyCompromise
                    | RevocationReasonCode::CaCompromise
                    | RevocationReasonCode::AaCompromise
            )
        )
    });
    match version < Version::V3_0 || compromise {
        true => Operation::Revoke,
        false => Operation::Deactivate,
    }
}

/// The request that takes an *Active* object out of use before it is destroyed.
pub(crate) enum Ending {
    Revoke(RevokeRequest),
    Deactivate(DeactivateRequest),
}

impl Ending {
    /// Whether it can be sent: without this, it would be known half way.
    pub(crate) fn check(&self, version: Version) -> Result<(), protocol::Error> {
        match self {
            Ending::Revoke(request) => request.encode(version),
            Ending::Deactivate(request) => request.encode(version),
        }
        .map(drop)
    }

    /// Without a `reason`, *Cessation of Operation*, or in KMIP 3.0 none: it is
    /// optional there (§6.1.14), and there are servers that refuse one.
    pub(crate) fn of(
        id: &Identifier,
        version: Version,
        reason: Option<&RevocationReason>,
    ) -> Ending {
        if ends_with(version, reason) == Operation::Revoke {
            let cessation = || RevocationReason::new(RevocationReasonCode::CessationOfOperation);
            return Ending::Revoke(RevokeRequest {
                unique_identifier: Some(id.clone()),
                revocation_reason: Some(reason.cloned().unwrap_or_else(cessation)),
                compromise_occurrence_date: None,
            });
        }
        // KMIP has fewer reasons to deactivate than to revoke.
        let deactivation_reason = reason.map(|reason| DeactivationReason {
            code: DeactivationReasonCode::Unspecified.into(),
            message: reason.message.clone().or(match reason.code {
                Enumerated::Known(RevocationReasonCode::Unspecified) => None,
                code => Some(code.to_string()),
            }),
        });
        Ending::Deactivate(DeactivateRequest {
            unique_identifier: id.clone(),
            deactivation_reason,
            deactivation_date: None,
        })
    }
}

/// Whether a server refuses with `error` because it finds no such object, which is not
/// that it is destroyed: another node may not have it yet, or this client may not be
/// let see it.
pub(crate) fn is_not_found(error: &Error) -> bool {
    refused_with(
        error,
        &[ResultReason::ItemNotFound, ResultReason::ObjectNotFound],
    )
}

fn refused_with(error: &Error, reasons: &[ResultReason]) -> bool {
    matches!(error, Error::Server { reason: Some(reason), .. }
        if reason.known().is_some_and(|reason| reasons.contains(&reason)))
}

/// The objects that a call makes for itself, and takes away before it ends. One is
/// destroyed only if it is proved to be of the call: its random name and its type
/// were read by the identifier that the server gave.
///
/// Written once for both clients ([`Sends`]); the synchronous one takes the end of each
/// with [`now`].
pub(crate) struct Temporaries<'c, C: Sends = Client> {
    pub(crate) client: &'c mut C,
    flow: &'static str,
    /// The object of the program: never one of these, whatever the server says.
    given: &'c Identifier,
    /// How its own requests are sent.
    options: CallOptions,
    /// What is read of an object besides what proves it.
    reads: &'static [Tag],
    /// The name of what is being asked for: the server may have it, or not.
    asked: Option<String>,
    made: Vec<Temporary>,
    left: Vec<Left>,
}

/// An object of the call, proved.
struct Temporary {
    id: Identifier,
    name: String,
    object_type: ObjectType,
}

impl<'c, C: Sends> Temporaries<'c, C> {
    pub(crate) fn new(client: &'c mut C, flow: &'static str, given: &'c Identifier) -> Self {
        Temporaries {
            client,
            flow,
            given,
            options: CallOptions::new(),
            reads: &[],
            asked: None,
            made: Vec::new(),
            left: Vec::new(),
        }
    }

    /// Its requests with `options`, and `reads` of each object besides what proves it.
    pub(crate) fn with(self, options: CallOptions, reads: &'static [Tag]) -> Self {
        // `..self` does not take what has a `Drop`.
        let mut own = self;
        (own.options, own.reads) = (options, reads);
        own
    }

    /// The name of the next object, about to be asked for: nobody else has it.
    pub(crate) fn name(&mut self) -> Result<String, Error> {
        let mut random = [0; 16];
        openssl::rand::rand_bytes(&mut random).map_err(|error| crate::signing::crypto(&error))?;
        let random = u128::from_ne_bytes(random);
        let name = format!("kmipkit-{}-{random:032x}", self.flow);
        self.asked = Some(name.clone());
        Ok(name)
    }

    /// What was asked for last was not made.
    pub(crate) fn nothing(&mut self) {
        self.asked = None;
    }

    /// How it sends a request that changes something.
    pub(crate) fn once(&self) -> CallOptions {
        once(&self.options)
    }

    /// Whether `id` is of an object that this call made.
    pub(crate) fn has(&self, id: &Identifier) -> bool {
        self.made.iter().any(|made| made.id == *id)
    }

    /// Remembers what a request made with `name`, to take it away, once it is
    /// proved, and gives what was read; or says which request failed, and why.
    pub(crate) async fn keep(
        &mut self,
        during: Operation,
        made: Result<Identifier, Error>,
        name: String,
        object_type: ObjectType,
    ) -> Result<(Identifier, GetAttributesResponse), (Operation, Error)> {
        let kept = self.kept(during, made, name, object_type).await;
        self.asked = None;
        kept
    }

    async fn kept(
        &mut self,
        during: Operation,
        made: Result<Identifier, Error>,
        name: String,
        object_type: ObjectType,
    ) -> Result<(Identifier, GetAttributesResponse), (Operation, Error)> {
        let id = match made {
            Ok(id) => id,
            Err(error) => {
                // Its answer did not come: the server may have it, now or later.
                if may_have_been_done(&error) && !self.found(&name, object_type).await {
                    let why = "the answer of the request that makes it did not come";
                    self.leave(None, name, object_type, false, why.into());
                }
                return Err((during, error));
            }
        };
        match self.proved(&id, &name, object_type).await {
            Ok(read) => {
                self.made.push(Temporary {
                    id: id.clone(),
                    name,
                    object_type,
                });
                Ok((id, read))
            }
            Err(error) => {
                // Without the identifier: it may be of another's object.
                let why = format!("whether {id} is that object is not proved: {error}");
                self.leave(None, name, object_type, true, why);
                Err((Operation::GetAttributes, error))
            }
        }
    }

    /// Reads again one that this call made.
    pub(crate) async fn read(&mut self, id: &Identifier) -> Result<GetAttributesResponse, Error> {
        let made = self.made.iter().find(|made| made.id == *id);
        let Some(Temporary {
            name, object_type, ..
        }) = made
        else {
            return Err(Error::UnexpectedResponse(
                "it is not of this call".to_string(),
            ));
        };
        let (name, object_type) = (name.clone(), *object_type);
        self.proved(id, &name, object_type).await
    }

    /// Looks for the object `name`, which may have been made: whether it is there,
    /// alone and proved, and so will be taken away.
    async fn found(&mut self, name: &str, object_type: ObjectType) -> bool {
        let Ok(Some(id)) = self.located(name).await else {
            return false;
        };
        if self.proved(&id, name, object_type).await.is_err() {
            return false;
        }
        self.made.push(Temporary {
            id,
            name: name.into(),
            object_type,
        });
        true
    }

    /// The only object with this name, of all the pages.
    async fn located(&mut self, name: &str) -> Result<Option<Identifier>, Error> {
        let (mut found, mut offset) = (Pages::default(), None);
        loop {
            let request = LocateRequest {
                maximum_items: None,
                offset_items: offset,
                storage_status_mask: None,
                object_group_member: None,
                object_class_mask: None,
                attributes: vec![Attribute::Name(Name::new(name))],
            };
            let options = reading(&self.options);
            let page = self.client.ask(&request, &options).await?;
            match found.add(page.unique_identifiers, page.located_items) {
                After::Ask(next) if found.ids.len() < 2 => offset = Some(next),
                After::Whole if found.ids.len() == 1 => return Ok(found.ids.pop()),
                _ => return Ok(None),
            }
        }
    }

    /// Reads `id`, which has to be the object of this call with this name.
    async fn proved(
        &mut self,
        id: &Identifier,
        name: &str,
        object_type: ObjectType,
    ) -> Result<GetAttributesResponse, Error> {
        let wrong = |what: &str| Err(Error::UnexpectedResponse(what.into()));
        if !names_one(id) {
            return wrong("it is no identifier of an object");
        }
        let same = |other: &Identifier| other.to_string() == id.to_string();
        if same(self.given) {
            return wrong("the server gave the identifier of the object of the program");
        }
        // The one it is told of is not another.
        if self
            .made
            .iter()
            .any(|made| same(&made.id) && made.name != name)
        {
            return wrong("the server gave the identifier of another object of this call");
        }
        let request = GetAttributesRequest {
            unique_identifier: Some(id.clone()),
            attribute_references: [Tag::Name, Tag::ObjectType, Tag::State]
                .iter()
                .chain(self.reads)
                .map(|tag| (*tag).into())
                .collect(),
        };
        let options = reading(&self.options);
        let read = self.client.ask(&request, &options).await?;
        let its = |attribute: &Attribute| match attribute {
            Attribute::Name(its) => its.value == name,
            _ => false,
        };
        let is_type = |attribute: &Attribute| matches!(attribute, Attribute::ObjectType(its) if *its == object_type);
        if !same(&read.unique_identifier)
            || !read.attributes.iter().any(its)
            || !read.attributes.iter().any(is_type)
        {
            return wrong("its name and its type are not those that were asked for");
        }
        Ok(read)
    }

    fn leave(
        &mut self,
        object: Option<Identifier>,
        name: String,
        object_type: ObjectType,
        sure: bool,
        why: String,
    ) {
        self.left.push(Left {
            object,
            name: Some(name),
            object_type,
            sure,
            why,
        });
    }

    /// Takes away all that the call made, the last first, but `result`, which is for the
    /// program: what is left, and the first that failed, with its request.
    pub(crate) async fn clean(
        mut self,
        result: Option<&Identifier>,
    ) -> (Vec<Left>, Option<(Operation, Error)>) {
        let mut first = None;
        let others = |made: &Temporary| Some(&made.id) != result;
        while let Some(at) = self.made.iter().rposition(others) {
            let made = &self.made[at];
            let (id, name, object_type) = (made.id.clone(), made.name.clone(), made.object_type);
            let taken = self.take_away(&id, &name, object_type).await;
            self.made.remove(at);
            if let Err((during, sure, error)) = taken {
                log_line!(
                    warn,
                    logging::CLIENT,
                    "{name} could not be destroyed: {error}"
                );
                self.leave(Some(id), name, object_type, sure, error.to_string());
                first.get_or_insert((during, error));
            }
        }
        self.made.clear();
        (std::mem::take(&mut self.left), first)
    }

    /// The request that failed, whether the object is there for sure, and why.
    async fn take_away(
        &mut self,
        id: &Identifier,
        name: &str,
        object_type: ObjectType,
    ) -> Result<(), (Operation, bool, Error)> {
        let destroyed = |error: &Error| refused_with(error, &[ResultReason::ObjectDestroyed]);
        let (mut again, mut looked, mut ended) = (true, 0, false);
        loop {
            let read = match self.proved(id, name, object_type).await {
                Err(error) if destroyed(&error) => return Ok(()),
                read => read.map_err(|error| {
                    let there = !is_not_found(&error);
                    (Operation::GetAttributes, there, error)
                })?,
            };
            let state = state_of(&read);
            let steps = to_destroy(state, self.client.version(), None).ok_or_else(|| {
                let state = state.map_or("not said".into(), |state| state.to_string());
                let error = Error::UnexpectedResponse(format!("its State is {state}"));
                (Operation::GetAttributes, true, error)
            })?;
            let Some(step) = steps.first() else {
                return Ok(());
            };
            if ended && *step != Operation::Destroy {
                let error = Error::UnexpectedResponse("it is still Active after it".into());
                return Err((*step, true, error));
            }
            let mut failed = self
                .step(id, *step, looked)
                .await
                .err()
                .map(|error| (*step, error));
            // On the same connection: what is there is what it was.
            if failed.is_none() && *step != Operation::Destroy {
                ended = true;
                if !self.client.keeps_connection() {
                    continue;
                }
                let sent = self.step(id, Operation::Destroy, looked).await;
                failed = sent.err().map(|error| (Operation::Destroy, error));
            }
            let Some((during, error)) = failed else {
                return Ok(());
            };
            if looks_again(&error, looked) {
                looked += 1;
                continue;
            }
            // The state is another now, or the server says so: it is read, once more.
            if again && refused_with(&error, &[ResultReason::WrongKeyLifecycleState]) {
                again = false;
                continue;
            }
            if !may_have_been_done(&error) {
                return match destroyed(&error) {
                    true => Ok(()),
                    false => Err((during, !is_not_found(&error), error)),
                };
            }
            // Nothing is asked for twice: only looked at. Not found is not gone here
            // either: the request may not have arrived, and another node may answer.
            let read = self.proved(id, name, object_type).await;
            // It was taken out of use, though the answer was lost: it goes on.
            let state = read.as_ref().ok().and_then(state_of);
            let out_of_use = matches!(
                state.and_then(|state| state.known()),
                Some(State::Deactivated | State::Compromised)
            );
            if during != Operation::Destroy && out_of_use {
                ended = true;
                continue;
            }
            return match read {
                Err(gone) if destroyed(&gone) => Ok(()),
                Ok(read) if to_destroy(state_of(&read), Version::V3_0, None) == Some(vec![]) => {
                    Ok(())
                }
                read => Err((during, read.is_ok(), error)),
            };
        }
    }

    /// Asks for a step, on the connection of the last look.
    async fn step(&mut self, id: &Identifier, step: Operation, looked: usize) -> Result<(), Error> {
        let options = CallOptions {
            opens: after_a_look(self.client, looked),
            ..once(&self.options)
        };
        if step == Operation::Destroy {
            let request = DestroyRequest {
                unique_identifier: Some(id.clone()),
            };
            return self.client.ask(&request, &options).await.map(drop);
        }
        match Ending::of(id, self.client.version(), None) {
            Ending::Revoke(request) => self.client.ask(&request, &options).await.map(drop),
            Ending::Deactivate(request) => self.client.ask(&request, &options).await.map(drop),
        }
    }
}

/// A panic in the middle, or a future that is dropped before its end: nobody else is told.
impl<C: Sends> Drop for Temporaries<'_, C> {
    fn drop(&mut self) {
        if let Some(name) = &self.asked {
            log_line!(
                warn,
                logging::CLIENT,
                "{name} was asked for, and may be in the server: it was not destroyed"
            );
        }
        for made in &self.made {
            log_line!(warn, logging::CLIENT, "{} was not destroyed", made.name);
        }
    }
}
