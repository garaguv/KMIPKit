//! Retiring an object: a convenience of this library over three operations
//! of KMIP, not an operation of its own.

use crate::Version;
#[cfg(doc)]
use crate::client::UnreadableAttributes;
use crate::client::flow::{
    Ending, Sends, after_a_look, looks_again, names_one, now, reading, state_of,
};
use crate::client::{CallOptions, Client, Error};
use crate::protocol::attributes::RevocationReason;
use crate::protocol::operations::{
    DestroyRequest, DestroyResponse, GetAttributesRequest, GetAttributesResponse,
};
use crate::protocol::{self, Enumerated, Identifier};
use crate::spec::{State, Tag};

impl Client {
    /// Revokes (in KMIP 3.0, deactivates) the object if it is Active, then
    /// destroys it: what a program
    /// does to take an object out of use whatever state it is in. A
    /// convenience of this library over standard operations, not an
    /// operation of KMIP.
    ///
    /// KMIP destroys an object only in the Pre-Active or Deactivated state
    /// (KMIP 2.1 §6.1.15), and a Compromised one becomes Destroyed
    /// Compromised (the state model, §4.57), so an Active object must be
    /// revoked first; and a server may refuse to revoke an object that is
    /// not Active (Cosmian KMS 5.30.0 refuses it for a Pre-Active one,
    /// unless the reason is a compromise). So [`send`](Retire::send) sends,
    /// in this order, each in a message of its own:
    ///
    /// 1. *Get Attributes* of the object's *State*, unless the call was told
    ///    the state ([`Retire::state`]) and the object by its identifier.
    ///    An object named by its *Name* (in KMIP 3.0) is the one of
    ///    the identifier this answers for the rest of the call, even if the
    ///    name passes to another object meanwhile. Only the state is read: an
    ///    attribute of the answer that cannot be read is set aside
    ///    ([`UnreadableAttributes::Keep`]) whatever the connection says;
    /// 2. only if the state is *Active*, *Revoke* with `reason`; in KMIP
    ///    3.0, where *Revoke* always makes the object Compromised (§6.1.51),
    ///    *Deactivate* unless `reason` is a compromise (*Key Compromise*,
    ///    *CA Compromise*, *AA Compromise*). KMIP has fewer reasons to
    ///    deactivate than to revoke, so the code is *Unspecified* and the
    ///    message, that of `reason` or, if it has none, the name of its code;
    /// 3. *Destroy*.
    ///
    /// The object is named to the server as the program names it, by its
    /// identifier or, in KMIP 3.0, by a *Reference* to it. A place in a batch
    /// ([`Identifier::Placeholder`], [`Identifier::Index`]) names nothing in a
    /// message of its own: it is [`Error::InvalidRequest`], and nothing is
    /// sent.
    ///
    /// If the connection is lost after 1, it is done again before the rest, twice at
    /// most. It does not ask the server who it is: with a connection for each request,
    /// or once that one was lost twice, the rest goes to who answers at the address.
    ///
    /// An object whose state the server does not give is destroyed without
    /// revoking it. The first request that fails ends the call with its
    /// error, and what was done stays done: an object revoked and not
    /// destroyed is Deactivated (or Compromised, as `reason` says).
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client, key: &str) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::attributes::RevocationReason;
    /// use kmipkit::spec::{RevocationReasonCode, State};
    ///
    /// let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    /// client.retire(key, reason.clone()).send()?;
    /// // A program that knows the state saves the Get Attributes.
    /// # let other = key;
    /// client.retire(other, reason).state(State::Active).send()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn retire(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        reason: RevocationReason,
    ) -> Retire<'_, Client> {
        Retire::new(self, unique_identifier.into(), reason)
    }
}

#[cfg(feature = "tokio")]
impl crate::aio::Client {
    /// Revokes the object if it is Active, then destroys it: what
    /// [`Client::retire`] does, with each request awaited.
    pub fn retire(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        reason: RevocationReason,
    ) -> Retire<'_, crate::aio::Client> {
        Retire::new(self, unique_identifier.into(), reason)
    }
}

/// An object being retired ([`Client::retire`]): revoked if it is Active,
/// then destroyed. Nothing is sent until [`send`](Retire::send).
#[derive(Debug)]
#[must_use = "retiring does nothing until it is sent"]
pub struct Retire<'c, C = Client> {
    client: &'c mut C,
    unique_identifier: Identifier,
    reason: RevocationReason,
    state: Option<Enumerated<State>>,
}

impl<'c, C> Retire<'c, C> {
    fn new(client: &'c mut C, unique_identifier: Identifier, reason: RevocationReason) -> Self {
        Retire {
            client,
            unique_identifier,
            reason,
            state: None,
        }
    }

    /// The object's state, as the program knows it: no *Get Attributes* is
    /// sent (unless the object is named by its *Name*), and the object is
    /// revoked only if `state` is *Active*.
    pub fn state(mut self, state: impl Into<Enumerated<State>>) -> Self {
        self.state = Some(state.into());
        self
    }

    /// The *Get Attributes* that reads the state.
    fn state_request(&self) -> GetAttributesRequest {
        GetAttributesRequest {
            unique_identifier: Some(self.unique_identifier.clone()),
            attribute_references: vec![Tag::State.into()],
        }
    }

    /// Whether the *Get Attributes* is sent: for the state, or for the
    /// identifier of an object named by its *Name*.
    fn asks(&self) -> Result<bool, Error> {
        (self.unique_identifier.outside_a_batch()).map_err(Error::InvalidRequest)?;
        Ok(self.state.is_none() || !names_one(&self.unique_identifier))
    }

    /// Takes from the answer to it the state, unless the program told it,
    /// and the identifier the other requests name the object by.
    fn learn(&mut self, response: GetAttributesResponse, told: bool) -> Result<(), Error> {
        if !told {
            self.state = state_of(&response).or(self.state);
        }
        if !names_one(&self.unique_identifier) {
            if !names_one(&response.unique_identifier) {
                return Err(Error::InvalidResponse(protocol::Error::Missing {
                    parent: Tag::ResponsePayload.into(),
                    tag: Tag::UniqueIdentifier,
                }));
            }
            self.unique_identifier = response.unique_identifier;
        }
        Ok(())
    }

    /// What takes an Active object out of use in this version.
    fn ending(&self, version: Version) -> Ending {
        Ending::of(&self.unique_identifier, version, Some(&self.reason))
    }

    fn destroy_request(&self) -> DestroyRequest {
        DestroyRequest {
            unique_identifier: Some(self.unique_identifier.clone()),
        }
    }
}

impl Retire<'_, Client> {
    /// Sends the requests ([`Client::retire`] lists them) and returns the
    /// response to *Destroy*.
    pub fn send(mut self) -> Result<DestroyResponse, Error> {
        let before = self.client.core.sent;
        let ended = now(destroyed(&mut self));
        ended.map_err(|error| error.having_sent(self.client.core.sent != before))
    }
}

#[cfg(feature = "tokio")]
impl Retire<'_, crate::aio::Client> {
    /// Sends the requests ([`Client::retire`] lists them) and returns the
    /// response to *Destroy*.
    pub async fn send(mut self) -> Result<DestroyResponse, Error> {
        let before = self.client.core.sent;
        let ended = destroyed(&mut self).await;
        ended.map_err(|error| error.having_sent(self.client.core.sent != before))
    }
}

/// Looks at the object, unless the program told all there is to know, and takes it
/// away.
async fn destroyed<C: Sends>(retire: &mut Retire<'_, C>) -> Result<DestroyResponse, Error> {
    if !retire.asks()? {
        return steps(retire, &CallOptions::new()).await;
    }
    let (request, options) = (retire.state_request(), reading(&CallOptions::new()));
    let told = retire.state.is_some();
    let mut looked = 0;
    loop {
        let response = retire.client.ask(&request, &options).await?;
        retire.learn(response, told)?;
        // The rest goes where the state was read, but with a connection for each request,
        // or once that one was lost too many times: then it opens its own.
        let asked = CallOptions {
            opens: after_a_look(retire.client, looked),
            ..CallOptions::new()
        };
        match steps(retire, &asked).await {
            Err(error) if looks_again(&error, looked) => looked += 1,
            ended => return ended,
        }
    }
}

async fn steps<C: Sends>(
    retire: &mut Retire<'_, C>,
    options: &CallOptions,
) -> Result<DestroyResponse, Error> {
    if retire.state == Some(Enumerated::Known(State::Active)) {
        match retire.ending(retire.client.version()) {
            Ending::Revoke(request) => retire.client.ask(&request, options).await.map(drop),
            Ending::Deactivate(request) => retire.client.ask(&request, options).await.map(drop),
        }?;
        retire.state = Some(State::Deactivated.into());
    }
    retire.client.ask(&retire.destroy_request(), options).await
}
