//! Destroying an object and all trace of it, in two calls: a plan that only reads,
//! and what the plan says, if everything is still so.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use super::of_several;
use crate::Version;
use crate::client::flow::{
    Ending, LOOKS, Sends, is_not_found, looks_again, names_one, now, once, reading, state_of,
    to_destroy,
};
use crate::client::interrupted::{Done, Interrupted, may_have_been_done};
use crate::client::{CallOptions, Client, Error, ErrorKind, Opens, Quoted, core};
use crate::codec;
use crate::protocol::attributes::{Attribute, Link, Name, RevocationReason};
use crate::protocol::operations::{
    AttributeReference, DestroyRequest, GetAttributesRequest, GetAttributesResponse,
    ObliterateRequest, Payload, ProtocolVersion, QueryRequest, QueryResponse, ServerInformation,
};
use crate::protocol::{self, Enumerated, Identifier, Item};
use crate::spec::{
    CryptographicAlgorithm, Enumeration, LinkType, ObjectType, Operation, QueryFunction, State, Tag,
};
use crate::transport;
use crate::ttlv::{self, Ttlv, Value};

/// What [`Client::purge`] would do to an object, and all that it compares before:
/// what [`Client::plan_purge`] read. Of one moment: it is not for later, nor for a
/// second time. From 2.0.0 on.
///
/// Its `Display` is for a person to read before saying yes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PurgePlan {
    /// The version of KMIP of the connection.
    pub version: Version,
    /// Who the server says it is: its *Vendor Identification*. With the two after
    /// it, what tells one server from another; if it says none of them, nothing does.
    pub vendor_identification: Option<String>,
    /// Its *Server Name*.
    pub server_name: Option<String>,
    /// Its *Server Serial Number*.
    pub server_serial_number: Option<String>,
    /// The object, as the server identifies it.
    pub unique_identifier: Identifier,
    /// Its *Object Type*.
    pub object_type: Enumerated<ObjectType>,
    /// When it was made: its *Initial Date*, in seconds since 1970.
    pub initial_date: i64,
    /// Its *State*.
    pub state: State,
    /// Its names.
    pub names: Vec<Name>,
    /// Its *Cryptographic Algorithm*, if the server says one.
    pub cryptographic_algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// Its *Cryptographic Length*, if the server says one.
    pub cryptographic_length: Option<i32>,
    /// What it is linked to, which stays as it is: the other key of a pair, the key
    /// that took its place.
    pub links: Vec<Link>,
    /// Why, as the program said it.
    pub reason: Option<RevocationReason>,
    /// What would be asked for, in order.
    pub steps: Vec<Operation>,
}

/// What [`Client::purge`] did. From 2.0.0 on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Purged {
    /// The object that was.
    pub unique_identifier: Identifier,
    /// What was done to it, in order.
    pub done: Vec<Done>,
    /// Whether the server, asked after, says that there is no such object. It is
    /// that it no longer shows it to this client, and nothing of its disks.
    pub confirmed: bool,
}

/// What the documentation of the two clients says.
macro_rules! purge {
    ($(#[$dropped:meta])* $client:ty, [$($async:tt)*], $run:ident) => {
        impl $client {
            /// Says what [`purge`](Self::purge) would do to the object, and
            /// **changes nothing**: it reads who the server is, what it does and
            /// what the object is.
            ///
            /// ```no_run
            /// # fn example(client: &mut kmipkit::Client, key: &str, yes: bool) -> Result<(), kmipkit::Error> {
            /// let plan = client.plan_purge(key, None)?;
            /// println!("{plan}");
            /// if yes {
            ///     let purged = client.purge(&plan)?;
            ///     println!("{}", purged.confirmed);
            /// }
            /// # Ok(())
            /// # }
            /// ```
            ///
            /// The steps depend on the *State*: *Deactivate* if it is *Active*, or
            /// *Revoke* if `reason` is a compromise; *Destroy*, unless it is
            /// destroyed already; and *Obliterate*. A `reason` is sent only with the
            /// first. An object that is named by its *Name* is the one that the
            /// server identifies now.
            ///
            /// It needs a connection that is kept: with
            /// [`Connection::PerRequest`](crate::client::Connection::PerRequest) it is
            /// refused, and so is the purge, with nothing sent.
            ///
            /// KMIP 3.0 only: before it there is no *Obliterate*, and it is an
            /// [`Error::InvalidRequest`] with nothing sent; so is a server that does
            /// not list one of the steps in its *Query*. A type, a state, a date or a
            /// name that the server does not say, or that cannot be read, is an
            /// [`Error::UnexpectedResponse`]. From 2.0.0 on.
            pub $($async)* fn plan_purge(
                &mut self,
                unique_identifier: impl Into<Identifier>,
                reason: Option<RevocationReason>,
            ) -> Result<PurgePlan, Error> {
                let options = CallOptions::new();
                $run!(self.plan_purge_with(unique_identifier, reason, &options))
            }

            /// [`plan_purge`](Self::plan_purge) with settings, a time limit or
            /// fields of the header for each request. From 2.0.0 on.
            pub $($async)* fn plan_purge_with(
                &mut self,
                unique_identifier: impl Into<Identifier>,
                reason: Option<RevocationReason>,
                options: &CallOptions,
            ) -> Result<PurgePlan, Error> {
                let id = unique_identifier.into();
                let before = self.core.sent;
                let planned = $run!(@ planned(self, id, reason, options));
                planned.map_err(|error| error.having_sent(self.core.sent != before))
            }

            /// Destroys the object of `plan` and has the server erase all trace of
            /// it, **for ever**: the steps of the plan, all of them and no other.
            ///
            /// Before the first it reads again who the server is and what the object
            /// is. If anything is not as in the plan (another server or version,
            /// another state, a name that it did not have, no such object), it is an
            /// [`Error::PlanChanged`], and nothing was touched. Every step is sent
            /// once. If one is refused or has no answer no other is sent, and it is
            /// an [`Error::Interrupted`], with what was done and whether it is sure.
            /// After either, make another plan. What destroys goes only on the connection
            /// on which the server and the object were looked at: if that is lost both are
            /// looked at again on another, twice, and then nothing else is sent.
            ///
            /// **KMIP has no request that compares and destroys.** Between the last
            /// reading and *Destroy* there is a moment in which another program can
            /// begin to use the object, or give it a name, and it is destroyed all the
            /// same; or put another in its place with the same identifier, and then
            /// that one is. While a purge runs, nobody else should change the object.
            ///
            /// **What only the object opens is lost**: data, and every key that was wrapped
            /// with it, which KMIP does not list. The audit log and the backups of the
            /// server stay, and so do the links of other objects to it, the keys derived
            /// from it and the copies given out or wrapped.
            ///
            $(#[$dropped])*
            /// From 2.0.0 on.
            pub $($async)* fn purge(&mut self, plan: &PurgePlan) -> Result<Purged, Error> {
                $run!(self.purge_with(plan, &CallOptions::new()))
            }

            /// [`purge`](Self::purge) with settings, a time limit or fields of the
            /// header for each request. From 2.0.0 on.
            pub $($async)* fn purge_with(
                &mut self,
                plan: &PurgePlan,
                options: &CallOptions,
            ) -> Result<Purged, Error> {
                $run!(self.purge_told(plan, options, &Purging::default()))
            }

            /// The same, telling `purging` what is done, for who cancels it from
            /// outside: the C library.
            #[doc(hidden)]
            pub $($async)* fn purge_told(
                &mut self,
                plan: &PurgePlan,
                options: &CallOptions,
                purging: &Purging,
            ) -> Result<Purged, Error> {
                let before = self.core.sent;
                let purged = $run!(@ purged(self, plan, options, purging));
                purged.map_err(|error| error.having_sent(self.core.sent != before))
            }
        }
    };
}

macro_rules! blocking {
    (@ $future:expr) => {
        now($future)
    };
    ($result:expr) => {
        $result
    };
}

purge!(Client, [], blocking);

#[cfg(feature = "tokio")]
macro_rules! awaited {
    (@ $future:expr) => {
        $future.await
    };
    ($future:expr) => {
        $future.await
    };
}

#[cfg(feature = "tokio")]
purge!(
    /// A future that is dropped before its end stops the purge where it is, and
    /// **nobody is told what was done**: the step under way may be done all the same.
    /// Make another plan, which says how the object is. To put a limit to it, give a
    /// time limit to each request ([`purge_with`](Self::purge_with)) and let it end.
    ///
    crate::aio::Client, [async], awaited);

/// What a purge has done so far.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct Purging(Arc<Mutex<Vec<Done>>>);

impl Purging {
    fn done(&self) -> Vec<Done> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn change(&self, how: impl FnOnce(&mut Vec<Done>)) {
        how(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Whether the last that was asked for was done.
    fn last_is(&self, sure: bool) {
        self.change(|done| {
            if let Some(last) = done.last_mut() {
                last.sure = sure;
            }
        });
    }

    /// The end of a purge of `plan` that was cancelled, if it had asked for anything.
    pub fn cancelled(&self, plan: &PurgePlan) -> Option<Error> {
        let during = self.done().last()?.operation;
        let error = Error::Stopped(
            ErrorKind::Refused,
            "the purge was cancelled half way".into(),
        );
        Some(plan.stopped(during, "it was cancelled", self, true, error))
    }
}

impl PurgePlan {
    /// The error of a purge that stopped at a step, which may have been done (`may_be`)
    /// or not.
    fn stopped(
        &self,
        during: Operation,
        what: &str,
        purging: &Purging,
        may_be: bool,
        error: Error,
    ) -> Error {
        let done = purging.done();
        // It was seen destroyed just before.
        let stays = during == Operation::Obliterate && !may_be;
        let mut message = match stays {
            true => "the object is destroyed; its record stays: ".to_string(),
            false => String::new(),
        };
        message += &format!("while purging {}, {what}; done:", Quoted(&self.id()));
        let mut separator = " ";
        for Done {
            operation, sure, ..
        } in &done
        {
            let doubt = if *sure { "" } else { " (not sure)" };
            message += &format!("{separator}{}{doubt}", operation.name());
            separator = ", ";
        }
        if done.is_empty() {
            message += " nothing";
        }
        message += ". No other step was sent: make another plan, which says what is left to do";
        Interrupted {
            done,
            may_repeat: false,
            ..Interrupted::new(during, message, error)
        }
        .into()
    }

    fn id(&self) -> String {
        self.unique_identifier.to_string()
    }

    /// The three things a server says of itself that do not change.
    fn server(&self) -> [&Option<String>; 3] {
        [
            &self.vendor_identification,
            &self.server_name,
            &self.server_serial_number,
        ]
    }

    /// The plan as bytes, for the C library: all that [`Client::purge`] looks at,
    /// written with the structures of KMIP.
    #[doc(hidden)]
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let version = self.version;
        let agreed = ProtocolVersion::from(version);
        let server = QueryResponse {
            vendor_identification: self.vendor_identification.clone(),
            server_information: Some(ServerInformation {
                server_name: self.server_name.clone(),
                server_serial_number: self.server_serial_number.clone(),
                ..ServerInformation::default()
            }),
            ..QueryResponse::default()
        };
        let mut attributes = vec![
            Attribute::ObjectType(self.object_type),
            Attribute::InitialDate(self.initial_date),
            Attribute::State(self.state.into()),
        ];
        attributes.extend(self.names.iter().cloned().map(Attribute::Name));
        let object = GetAttributesResponse {
            unique_identifier: self.unique_identifier.clone(),
            attributes,
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        let fields = || -> Result<Vec<Ttlv>, protocol::Error> {
            let mut fields = vec![
                Ttlv::new(Tag::ProtocolVersionMajor, Value::Integer(agreed.major)),
                Ttlv::new(Tag::ProtocolVersionMinor, Value::Integer(agreed.minor)),
                Ttlv::structure(Tag::ServerInformation, server.encode(version)?),
                Ttlv::structure(Tag::Attributes, object.encode(version)?),
            ];
            if let Some(reason) = &self.reason {
                fields.push(reason.encode(Tag::RevocationReason, version)?);
            }
            Ok(fields)
        };
        let fields = fields().map_err(Error::InvalidRequest)?;
        ttlv::encode(&Ttlv::structure(Tag::ResponsePayload, fields)).map_err(Error::Encode)
    }

    /// The plan of [`to_bytes`](PurgePlan::to_bytes), without what is only to be
    /// read; `None` if it is not one.
    #[doc(hidden)]
    pub fn from_bytes(bytes: &[u8]) -> Option<PurgePlan> {
        let whole = ttlv::decode(bytes).ok()?;
        let Value::Structure(fields) = &whole.value else {
            return None;
        };
        let (Value::Integer(major), Value::Integer(minor)) =
            (&fields.first()?.value, &fields.get(1)?.value)
        else {
            return None;
        };
        let version = Version::from_parts(*major, *minor)?;
        let inside = |index: usize| match &fields.get(index)?.value {
            Value::Structure(fields) => Some(fields),
            _ => None,
        };
        let server = QueryResponse::decode(inside(2)?, version).ok()?;
        let object = GetAttributesResponse::decode(inside(3)?, version).ok()?;
        let reason = match fields.get(4) {
            Some(item) => {
                Some(RevocationReason::decode(item, Tag::RevocationReason, version).ok()?)
            }
            None => None,
        };
        plan(version, server, object, reason).ok()
    }
}

/// What of an object is compared, as the server says it now.
struct Seen {
    object_type: Enumerated<ObjectType>,
    initial_date: i64,
    state: State,
    names: Vec<Name>,
}

impl Seen {
    /// What `read` says, or what it does not: KMIP says that each object has always a
    /// type, a date and a state (3.0 §4.41, §4.28, §4.67).
    fn of(read: &GetAttributesResponse) -> Result<Seen, String> {
        for tag in [Tag::ObjectType, Tag::InitialDate, Tag::State, Tag::Name] {
            if read.unread_attributes.iter().any(|item| item.tag == tag) {
                return Err(format!("its {} cannot be read", tag.name()));
            }
        }
        let missing = |tag: Tag| format!("the server does not say its {}", tag.name());
        let find = |tag: Tag| {
            let mut attributes = read.attributes.iter();
            attributes
                .find(|attribute| attribute.tag() == tag)
                .ok_or_else(|| missing(tag))
        };
        let (Attribute::ObjectType(object_type), Attribute::InitialDate(initial_date)) =
            (find(Tag::ObjectType)?, find(Tag::InitialDate)?)
        else {
            return Err("its type and its date cannot be read".into());
        };
        let state = state_of(read).ok_or_else(|| missing(Tag::State))?;
        Ok(Seen {
            object_type: *object_type,
            initial_date: *initial_date,
            state: (state.known()).ok_or_else(|| format!("its State, {state}, is not known"))?,
            names: read
                .attributes
                .iter()
                .filter_map(|attribute| match attribute {
                    Attribute::Name(name) => Some(name.clone()),
                    _ => None,
                })
                .collect(),
        })
    }

    /// Whether it is another object than that of `plan`: how.
    fn is_another(&self, plan: &PurgePlan) -> Option<String> {
        if self.object_type != plan.object_type {
            return Some(format!(
                "it is of the type {}, and it was {}",
                self.object_type, plan.object_type
            ));
        }
        (self.initial_date != plan.initial_date).then(|| {
            format!(
                "it was made on {}, and that of the plan on {}: it is another object",
                codec::date_text(self.initial_date),
                codec::date_text(plan.initial_date)
            )
        })
    }
}

/// The attributes that a plan shows, and those that a purge compares.
fn shown() -> Vec<AttributeReference> {
    let links = LinkType::ENTRIES.iter();
    let mut tags: Vec<Tag> = links
        .filter_map(|entry| Link::tag(entry.item, Version::V3_0))
        .collect();
    tags.extend([Tag::CryptographicAlgorithm, Tag::CryptographicLength]);
    let mut all = compared();
    all.extend(tags.into_iter().map(AttributeReference::from));
    all
}

fn compared() -> Vec<AttributeReference> {
    [Tag::ObjectType, Tag::InitialDate, Tag::State, Tag::Name]
        .map(AttributeReference::from)
        .into()
}

/// What is asked for of an object in this state, in order.
fn steps(state: State, version: Version, reason: Option<&RevocationReason>) -> Vec<Operation> {
    let known = to_destroy(Some(state.into()), version, reason);
    let mut steps = known.expect("a state that is known");
    // It has no rule of state (3.0 §6.1.41), and only Destroy says that the material
    // is destroyed (§6.1.20): never alone, but of what is destroyed already.
    steps.push(Operation::Obliterate);
    steps
}

/// Refuses, before anything is sent, a version without *Obliterate*, and a client with a
/// connection for each request: what destroys could go to a server that was not asked
/// who it is.
fn can_purge<C: Sends>(client: &C) -> Result<(), Error> {
    has_obliterate(client.version())?;
    if client.keeps_connection() {
        return Ok(());
    }
    let why = "a purge needs a connection that is kept: this client opens one for each request, and \
               what destroys could go to another server than the one that was looked at";
    Err(transport::Error::Configuration(why.into()).into())
}

fn has_obliterate(version: Version) -> Result<(), Error> {
    match Operation::Obliterate.is_defined_in(version) {
        true => Ok(()),
        false => Err(Error::InvalidRequest(protocol::Error::NotInVersion {
            what: Operation::Obliterate.name().into(),
            version,
        })),
    }
}

fn plan(
    version: Version,
    server: QueryResponse,
    read: GetAttributesResponse,
    reason: Option<RevocationReason>,
) -> Result<PurgePlan, String> {
    let seen = Seen::of(&read)?;
    let information = server.server_information.unwrap_or_default();
    let mut attributes = read.attributes.iter();
    Ok(PurgePlan {
        version,
        vendor_identification: server.vendor_identification,
        server_name: information.server_name,
        server_serial_number: information.server_serial_number,
        unique_identifier: read.unique_identifier,
        object_type: seen.object_type,
        initial_date: seen.initial_date,
        state: seen.state,
        names: seen.names,
        cryptographic_algorithm: attributes.clone().find_map(|attribute| match attribute {
            Attribute::CryptographicAlgorithm(algorithm) => Some(*algorithm),
            _ => None,
        }),
        cryptographic_length: attributes.find_map(|attribute| match attribute {
            Attribute::CryptographicLength(length) => Some(*length),
            _ => None,
        }),
        links: (read.attributes.iter())
            .filter_map(Attribute::as_link)
            .collect(),
        steps: steps(seen.state, version, reason.as_ref()),
        reason,
    })
}

async fn planned<C: Sends>(
    client: &mut C,
    id: Identifier,
    reason: Option<RevocationReason>,
    options: &CallOptions,
) -> Result<PurgePlan, Error> {
    let version = client.version();
    can_purge(client)?;
    of_several(options)?;
    id.outside_a_batch().map_err(Error::InvalidRequest)?;
    let options = &reading(options);
    if let Some(reason) = &reason {
        // Whatever the state is: a reason that cannot be sent is said before.
        let ending = Ending::of(&id, version, Some(reason));
        ending.check(version).map_err(Error::InvalidRequest)?;
    }
    let query = QueryRequest {
        query_functions: vec![
            QueryFunction::QueryOperations.into(),
            QueryFunction::QueryServerInformation.into(),
        ],
        ..QueryRequest::default()
    };
    let request = GetAttributesRequest {
        unique_identifier: Some(id.clone()),
        attribute_references: shown(),
    };
    // Both on one connection: who says who it is is who has the object. They only read,
    // so both are asked again if it is lost.
    let here = CallOptions {
        opens: Opens::Never,
        ..options.clone()
    };
    let mut looked = 0;
    let (server, read) = loop {
        let server = client.ask(&query, options).await?;
        match client.ask(&request, &here).await {
            Ok(read) => break (server, read),
            Err(error) if looked < LOOKS && error.is_connection_failure() => looked += 1,
            Err(error) => return Err(lost(error, looked)),
        }
    };
    let does = server.operations.clone();
    let wrong = |what: String| Error::UnexpectedResponse(format!("of the object {id}, {what}"));
    let its = &read.unique_identifier;
    if !names_one(its) || names_one(&id) && its.to_string() != id.to_string() {
        return Err(wrong(format!("the server answered about {its}")));
    }
    let plan = plan(version, server, read, reason).map_err(wrong)?;
    match plan
        .steps
        .iter()
        .find(|step| !does.contains(&(**step).into()))
    {
        None => Ok(plan),
        Some(step) => Err(Error::InvalidRequest(protocol::Error::Invalid {
            tag: Tag::Operation.into(),
            reason: format!(
                "the server does not list {}, which the purge needs, among the operations it does",
                step.name()
            ),
        })),
    }
}

/// `error`, or why nothing else is sent if it is that there was no connection to send on
/// for the last time, once it was `looked` so many times.
fn lost(error: Error, looked: usize) -> Error {
    let closed = matches!(&error, Error::Transport(transport::Error::Io(why))
        if core::is_connection_lost(why));
    if !closed || looked == 0 || looks_again(&error, looked) {
        return error;
    }
    let why = "the connection was closed each time after the server was asked who it is, by the \
               server or on the way, and a purge and its plan go only on that one";
    let why = std::io::Error::new(std::io::ErrorKind::NotConnected, why);
    Error::Transport(transport::Error::Io(why))
}

/// What there is now where the object of the plan was.
enum Now {
    Is(Seen),
    /// The server says that there is none.
    Gone(Error),
    /// Something else: what.
    Other(String),
    NotKnown(Error),
}

async fn look<C: Sends>(client: &mut C, plan: &PurgePlan, options: &CallOptions) -> Now {
    let request = GetAttributesRequest {
        unique_identifier: Some(plan.unique_identifier.clone()),
        attribute_references: compared(),
    };
    let read = match client.ask(&request, options).await {
        Ok(read) => read,
        Err(error) if is_not_found(&error) => return Now::Gone(error),
        Err(error) => return Now::NotKnown(error),
    };
    if read.unique_identifier.to_string() != plan.id() {
        let other = Quoted(&read.unique_identifier.to_string()).to_string();
        return Now::Other(format!("the server answered about {other}"));
    }
    match Seen::of(&read) {
        Ok(seen) => match seen.is_another(plan) {
            None => Now::Is(seen),
            Some(how) => Now::Other(how),
        },
        Err(why) => Now::Other(why),
    }
}

fn is_destroyed(state: State) -> bool {
    matches!(state, State::Destroyed | State::DestroyedCompromised)
}

/// Fails if the server is not that of the plan.
async fn same_server<C: Sends>(
    client: &mut C,
    plan: &PurgePlan,
    options: &CallOptions,
) -> Result<(), Error> {
    let query = QueryRequest {
        query_functions: vec![QueryFunction::QueryServerInformation.into()],
        ..QueryRequest::default()
    };
    let server = client.ask(&query, options).await?;
    let its = server.server_information.unwrap_or_default();
    let now = [
        &server.vendor_identification,
        &its.server_name,
        &its.server_serial_number,
    ];
    let what = [
        "Vendor Identification",
        "Server Name",
        "Server Serial Number",
    ];
    let said = |text: &Option<String>| match text {
        Some(text) => format!("{text:?}"),
        None => "nothing".into(),
    };
    for (what, (now, was)) in what.iter().zip(now.into_iter().zip(plan.server())) {
        if now != was {
            let cluster = match *what {
                "Server Serial Number" => {
                    ". It may be another node of the same cluster, if each has its own: then make \
                     the plan and purge on one node"
                }
                _ => "",
            };
            return Err(Error::PlanChanged(format!(
                "the server is another: its {what} is {}, and it was {}{cluster}",
                said(now),
                said(was)
            )));
        }
    }
    Ok(())
}

/// What the object has to be before a step.
#[derive(Clone, Copy)]
enum Wanted {
    /// In this state, with no name that the plan has not.
    In(State),
    Destroyed,
}

impl Wanted {
    /// Fails, with what is different.
    fn check(self, plan: &PurgePlan, now: Now) -> Result<(), Error> {
        let changed = |what: String| Err(Error::PlanChanged(what));
        let id = plan.id();
        let id = Quoted(&id);
        let seen = match now {
            Now::Is(seen) => seen,
            Now::Gone(error) => {
                return changed(format!(
                    "{id} is not found, which is not that it is destroyed: this client may not be \
                     let see it, or the server may keep no record of it ({error})"
                ));
            }
            Now::Other(how) => return changed(format!("of {id}, {how}")),
            Now::NotKnown(error) => return Err(error),
        };
        let state = match self {
            Wanted::Destroyed if is_destroyed(seen.state) => return Ok(()),
            Wanted::Destroyed => {
                return changed(format!("{id} is {}, and not destroyed", seen.state.name()));
            }
            Wanted::In(state) => state,
        };
        if seen.state != state {
            return changed(format!(
                "{id} is {}, and it was {}",
                seen.state.name(),
                state.name()
            ));
        }
        // One less is of no harm; one more may be that of a key in use.
        match seen.names.iter().find(|name| !plan.names.contains(name)) {
            Some(name) => changed(format!(
                "{id} has a name that it had not, {:?}: it may be in use again",
                name.value
            )),
            None => Ok(()),
        }
    }
}

/// A purge under way: where it looks, and what it has done.
struct Purge<'p, C> {
    client: &'p mut C,
    plan: &'p PurgePlan,
    /// How the requests that read are sent, and those that change.
    reads: CallOptions,
    changes: CallOptions,
    purging: &'p Purging,
    /// How many times the connection was lost between a look and what it was for.
    looked: usize,
}

impl<C: Sends> Purge<'_, C> {
    /// Asks who the server is and what there is now, both on one connection, which the
    /// step that follows goes on.
    async fn look_anew(&mut self) -> Result<Now, Error> {
        loop {
            same_server(self.client, self.plan, &self.reads).await?;
            let now = self.look_here().await;
            match now {
                Now::NotKnown(error) if looks_again(&error, self.looked) => self.looked += 1,
                now => return Ok(now),
            }
        }
    }

    /// Looks on the connection there is, and opens none: who is at the other end of
    /// another was not asked who it is.
    async fn look_here(&mut self) -> Now {
        let options = CallOptions {
            opens: Opens::Never,
            ..self.reads.clone()
        };
        look(self.client, self.plan, &options).await
    }

    /// Looks again, and asks who the server is only if the connection is another.
    async fn look_again(&mut self) -> Result<Now, Error> {
        match self.look_here().await {
            Now::NotKnown(error) if looks_again(&error, self.looked) => self.looked += 1,
            now => return Ok(now),
        }
        self.look_anew().await
    }

    /// Fails if what there is, `now`, is not `wanted`: with nothing touched, or half
    /// way, where nothing else is sent.
    fn check(&self, wanted: Wanted, now: Result<Now, Error>) -> Result<(), Error> {
        let seen = matches!(now, Ok(Now::Is(_)));
        let Err(error) = now.and_then(|now| wanted.check(self.plan, now)) else {
            return Ok(());
        };
        let error = lost(error, self.looked);
        if self.purging.done().is_empty() {
            return Err(error);
        }
        let (what, error) = match error {
            Error::PlanChanged(what) => {
                // The server said that it had destroyed it, and shows it as it was.
                if seen && matches!(wanted, Wanted::Destroyed) {
                    self.purging.last_is(false);
                }
                let text = format!("it is no longer as in the plan: {what}");
                (what, Error::Stopped(ErrorKind::InvalidResponse, text))
            }
            error => ("what there is now could not be read".into(), error),
        };
        Err(self.stopped(Operation::GetAttributes, &what, error))
    }

    fn stopped(&self, during: Operation, what: &str, error: Error) -> Error {
        let may_be = may_have_been_done(&error);
        let error = lost(error, self.looked);
        self.plan.stopped(during, what, self.purging, may_be, error)
    }

    async fn run(mut self) -> Result<Purged, Error> {
        let mut wanted = Wanted::In(self.plan.state);
        let now = self.look_anew().await;
        self.check(wanted, now)?;
        for step in &self.plan.steps {
            if *step == Operation::Obliterate {
                wanted = Wanted::Destroyed;
                let now = self.look_again().await;
                self.check(wanted, now)?;
            }
            self.step(*step, wanted).await?;
            wanted = match step {
                Operation::Revoke => Wanted::In(State::Compromised),
                Operation::Deactivate => Wanted::In(State::Deactivated),
                _ => Wanted::Destroyed,
            };
        }
        let confirmed = matches!(self.look_again().await, Ok(Now::Gone(_)));
        Ok(Purged {
            unique_identifier: self.plan.unique_identifier.clone(),
            done: self.purging.done(),
            confirmed,
        })
    }

    /// Asks for a step, on the connection of the last look. If that one is lost before it
    /// leaves, both are looked at again on another, and at last it is not sent.
    async fn step(&mut self, step: Operation, wanted: Wanted) -> Result<(), Error> {
        loop {
            // Said before it is known: who cancels it now has to be told.
            self.purging.change(|done| {
                done.push(Done {
                    operation: step,
                    object: Some(self.plan.unique_identifier.clone()),
                    sure: false,
                });
            });
            let Err(error) = self.send(step).await else {
                self.purging.last_is(true);
                return Ok(());
            };
            if may_have_been_done(&error) {
                return Err(self.without_answer(step, error).await);
            }
            self.purging.change(|done| drop(done.pop()));
            if looks_again(&error, self.looked) {
                self.looked += 1;
                let now = self.look_anew().await;
                self.check(wanted, now)?;
                continue;
            }
            let what = match error.is_refusal() {
                true => format!("{} was refused", step.name()),
                false => format!("{} could not be sent", step.name()),
            };
            return Err(self.stopped(step, &what, error));
        }
    }

    async fn send(&mut self, step: Operation) -> Result<(), Error> {
        let options = &CallOptions {
            opens: Opens::Never,
            ..self.changes.clone()
        };
        let id = &self.plan.unique_identifier;
        match step {
            Operation::Obliterate => {
                let request = ObliterateRequest {
                    unique_identifier: id.clone(),
                };
                self.client.ask(&request, options).await.map(drop)
            }
            Operation::Destroy => {
                let request = DestroyRequest {
                    unique_identifier: Some(id.clone()),
                };
                self.client.ask(&request, options).await.map(drop)
            }
            _ => match Ending::of(id, self.plan.version, self.plan.reason.as_ref()) {
                Ending::Revoke(request) => self.client.ask(&request, options).await.map(drop),
                Ending::Deactivate(request) => self.client.ask(&request, options).await.map(drop),
            },
        }
    }

    /// The end of a purge at a step that had no answer: with what there is now.
    async fn without_answer(&mut self, step: Operation, error: Error) -> Error {
        let now = match self.look_anew().await {
            Ok(Now::Is(seen)) => {
                self.purging.last_is(match step {
                    Operation::Obliterate => false,
                    Operation::Destroy => is_destroyed(seen.state),
                    Operation::Revoke => seen.state == State::Compromised,
                    _ => seen.state == State::Deactivated,
                });
                format!("the object is now {}", seen.state.name())
            }
            Ok(Now::Gone(_)) => "the object is not found now".into(),
            Ok(Now::Other(how)) => format!("of what is there now, {how}"),
            Err(Error::PlanChanged(how)) => format!("what there is now is not known: {how}"),
            Ok(Now::NotKnown(why)) | Err(why) => {
                format!("what there is now could not be read: {why}")
            }
        };
        self.stopped(
            step,
            &format!("{} had no answer; {now}", step.name()),
            error,
        )
    }
}

async fn purged<C: Sends>(
    client: &mut C,
    plan: &PurgePlan,
    options: &CallOptions,
    purging: &Purging,
) -> Result<Purged, Error> {
    let version = client.version();
    can_purge(client)?;
    of_several(options)?;
    if version != plan.version || plan.steps != steps(plan.state, version, plan.reason.as_ref()) {
        return Err(Error::PlanChanged(format!(
            "the connection speaks KMIP {version}, and the plan is of KMIP {} and the state {}",
            plan.version,
            plan.state.name()
        )));
    }
    let purge = Purge {
        client,
        plan,
        reads: reading(options),
        changes: once(options),
        purging,
        looked: 0,
    };
    purge.run().await
}

impl fmt::Display for PurgePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // What a server says breaks no line, and ends where it ends. An identifier is
        // whole: it is what is destroyed.
        let quoted = |text: &str, quote: char| {
            let text = codec::on_one_line(text).replace(quote, &format!("\\{quote}"));
            format!("{quote}{text}{quote}")
        };
        let text = |text: &str| quoted(text, '"');
        let id = |id: &Identifier| quoted(&id.to_string(), '`');
        let list = |of: Vec<String>| match of.is_empty() {
            true => "none".to_string(),
            false => of.join(", "),
        };
        write!(
            f,
            "Object: {}, {}",
            id(&self.unique_identifier),
            self.object_type
        )?;
        if let Some(algorithm) = self.cryptographic_algorithm {
            write!(f, ", {algorithm}")?;
        }
        if let Some(length) = self.cryptographic_length {
            write!(f, ", {length} bits")?;
        }
        writeln!(f, ", made on {}", codec::date_text(self.initial_date))?;
        writeln!(f, "State: {}", self.state.name())?;
        let names = self.names.iter().map(|name| text(&name.value)).collect();
        writeln!(f, "Names: {}", list(names))?;
        let link = |link: &Link| format!("{} {}", link.link_type, id(&link.linked_object));
        let links = list(self.links.iter().map(link).collect());
        writeln!(f, "Links, which stay: {links}")?;
        let what = ["", "name ", "serial number "];
        let server = what.iter().zip(self.server());
        let server =
            server.filter_map(|(what, its)| Some(format!("{what}{}", text(its.as_ref()?))));
        let server = list(server.collect());
        write!(f, "Server: KMIP {}, {server}", self.version)?;
        if self.server_serial_number.is_none() {
            f.write_str(
                "; it says no serial number: another server of the same product cannot be told \
                 from it",
            )?;
        }
        let steps: Vec<_> = self
            .steps
            .iter()
            .map(|step| step.name().to_string())
            .collect();
        write!(f, "\nSteps: {}", steps.join(", "))?;
        if let Some(reason) = &self.reason {
            write!(f, "; reason: {}", reason.code)?;
            if let Some(message) = &reason.message {
                write!(f, " {}", text(message))?;
            }
            if self.state != State::Active {
                f.write_str(", not sent since the object is not Active")?;
            }
        }
        f.write_str(
            "\nWhat is lost for ever: what only this object opens, which is data and every key \
             wrapped with it, and any key still to be derived from it. KMIP does not list them: \
             that there are no links is not that nothing depends on it\
             \nWhat stays: the audit log and the backups of the server, the links of other \
             objects, the keys derived from this one, and the copies given out or wrapped",
        )
    }
}
