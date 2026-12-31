//! Retiring an object: a convenience of this library over three operations
//! of KMIP, not an operation of its own.

use crate::Version;
use crate::client::{CallOptions, Client, Error, UnreadableAttributes};
use crate::protocol::attributes::{Attribute, DeactivationReason, RevocationReason};
use crate::protocol::operations::{
    DeactivateRequest, DestroyRequest, DestroyResponse, GetAttributesRequest,
    GetAttributesResponse, RevokeRequest,
};
use crate::protocol::{self, Enumerated, Identifier};
use crate::spec::{DeactivationReasonCode, RevocationReasonCode, State, Tag};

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

    /// How the *Get Attributes* that reads the state is sent: only the
    /// state matters, so an attribute of the answer that cannot be read
    /// is set aside instead of failing the call (some servers send
    /// attributes that are not as KMIP defines them in every answer).
    fn state_options() -> CallOptions {
        CallOptions::new().unreadable_attributes(UnreadableAttributes::Keep)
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
    fn learn(&mut self, response: GetAttributesResponse) -> Result<(), Error> {
        self.state = self.state.or_else(|| state_of(&response));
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
        let compromise = matches!(
            self.reason.code,
            Enumerated::Known(
                RevocationReasonCode::KeyCompromise
                    | RevocationReasonCode::CaCompromise
                    | RevocationReasonCode::AaCompromise
            )
        );
        if version < Version::V3_0 || compromise {
            return Ending::Revoke(RevokeRequest {
                unique_identifier: Some(self.unique_identifier.clone()),
                revocation_reason: Some(self.reason.clone()),
                compromise_occurrence_date: None,
            });
        }
        let message = self.reason.message.clone().or(match self.reason.code {
            Enumerated::Known(RevocationReasonCode::Unspecified) => None,
            code => Some(code.to_string()),
        });
        Ending::Deactivate(DeactivateRequest {
            unique_identifier: self.unique_identifier.clone(),
            deactivation_reason: Some(DeactivationReason {
                code: DeactivationReasonCode::Unspecified.into(),
                message,
            }),
            deactivation_date: None,
        })
    }

    fn destroy_request(&self) -> DestroyRequest {
        DestroyRequest {
            unique_identifier: Some(self.unique_identifier.clone()),
        }
    }
}

/// Whether `id` is of one object, always the same: a *Name* may pass to another.
pub(super) fn names_one(id: &Identifier) -> bool {
    matches!(id, Identifier::Id(_) | Identifier::Reference(_))
}

/// What takes an Active object out of use before it is destroyed.
enum Ending {
    Revoke(RevokeRequest),
    Deactivate(DeactivateRequest),
}

/// The state among the attributes the server gave, if it gave it.
fn state_of(response: &GetAttributesResponse) -> Option<Enumerated<State>> {
    response
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::State(state) => Some(*state),
            _ => None,
        })
}

impl Retire<'_, Client> {
    /// Sends the requests ([`Client::retire`] lists them) and returns the
    /// response to *Destroy*.
    pub fn send(mut self) -> Result<DestroyResponse, Error> {
        let before = self.client.core.sent;
        let destroyed = self.destroyed();
        destroyed.map_err(|error| error.having_sent(self.client.core.sent != before))
    }

    fn destroyed(&mut self) -> Result<DestroyResponse, Error> {
        if self.asks()? {
            let response = self
                .client
                .send_with(&self.state_request(), &Self::state_options())?;
            self.learn(response)?;
        }
        if self.state == Some(Enumerated::Known(State::Active)) {
            match self.ending(self.client.version()) {
                Ending::Revoke(request) => self.client.send(&request).map(drop),
                Ending::Deactivate(request) => self.client.send(&request).map(drop),
            }?;
        }
        self.client.send(&self.destroy_request())
    }
}

#[cfg(feature = "tokio")]
impl Retire<'_, crate::aio::Client> {
    /// Sends the requests ([`Client::retire`] lists them) and returns the
    /// response to *Destroy*.
    pub async fn send(mut self) -> Result<DestroyResponse, Error> {
        let before = self.client.core.sent;
        let destroyed = self.destroyed().await;
        destroyed.map_err(|error| error.having_sent(self.client.core.sent != before))
    }

    async fn destroyed(&mut self) -> Result<DestroyResponse, Error> {
        if self.asks()? {
            let response = self
                .client
                .send_with(&self.state_request(), &Self::state_options())
                .await?;
            self.learn(response)?;
        }
        if self.state == Some(Enumerated::Known(State::Active)) {
            match self.ending(self.client.version()) {
                Ending::Revoke(request) => self.client.send(&request).await.map(drop),
                Ending::Deactivate(request) => self.client.send(&request).await.map(drop),
            }?;
        }
        self.client.send(&self.destroy_request()).await
    }
}
