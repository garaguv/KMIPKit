//! The probe's own objects: made only where a setting cannot be measured
//! without one, each named `kmipkit-probe-<run>-<n>` and listed in the ledger
//! ([`crate::ledger`]); and the cleanup, which destroys every one of them,
//! newest first, and then checks that none is left that can be used.
//!
//! **What the probe may act on.** An identifier is never trusted for itself.
//! One the server gave in the answer to the request that made an object is
//! the probe's ([`claim`]) unless it was seen before (*Locate* gave it, or
//! another such answer) or the server, asked for its *Name* and its *Object
//! Type*, says others: then it is of somebody else, and nothing is done to
//! it. That a server does not say the *Name* does not make the object
//! another's: it was just made for the probe.
//!
//! One read from a ledger file is older, and the server may have been
//! restored, or the file be another's; and one that *Locate* gave is only
//! what a search found. Either is the probe's only if the server says now
//! that the object has the name looked for and no other, and is of the type
//! the probe makes with it ([`Told::proves`], the one check there is). A
//! server need not keep the *Name* of a certificate (Cosmian KMS 5.30.0
//! does not): one of a ledger that the server says is a certificate is the
//! probe's if it has the subject the probe gives
//! ([`vendor::is_own_certificate`]). Anything else is not touched, and is
//! reported; and so is everything there is with the name of one object when
//! more than one has it, since only one was made.
//!
//! An identifier is of the server that gave it: each object is destroyed
//! where it was made, or proved again ([`Place::same_server`]).
//!
//! What *Locate* gives is never trusted either: a server that does not read
//! the *Name* it is asked for may answer with every object its client can
//! see, and such a server is what the probe is for. So before *Locate* is
//! used ([`find`]: for a name whose answer was lost, and to check at the end
//! that nothing has the name of an object destroyed) it is asked for a name
//! no object has, as a control; and each object it gives is asked for its
//! *Name* and its type.
//!
//! An object counts as gone only when the server said so: an answer that
//! did not arrive, or that could not be read, is not a *no*; and neither is
//! a *Locate* that finds nothing.

use std::collections::HashSet;

use kmipkit::Version;
use kmipkit::pages::{After, Pages};
use kmipkit::protocol::attributes::{Attribute, Name, RevocationReason};
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{
    AttributeReference, CreateRequest, DestroyRequest, GetAttributesRequest, GetRequest, Operation,
    RevokeRequest,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration as _, ObjectType, ResultReason,
    RevocationReasonCode, State, Tag,
};

use crate::knobs::Choice;
use crate::ledger::{Ledger, kind_of};
use crate::session::{Answer, Session, answer_of};
use crate::vendor;
use crate::wire::Channel;

/// The most objects that *Locate* gives for one name that are asked for
/// their *Name*: a server that looks by name gives one.
const MAX_ASKED: usize = 4;

/// An object the probe made.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Made {
    /// Its *Unique Identifier*.
    pub id: String,
    /// Its name, `kmipkit-probe-<run>-<n>`.
    pub name: String,
    /// What it is, in a few words.
    pub what: String,
    /// Its *Object Type*.
    pub(crate) kind: Option<ObjectType>,
    /// Where it was made, and is destroyed; `None` if its ledger does not
    /// say.
    pub(crate) place: Option<Place>,
    /// Whether the server gives `id` as a *Reference* of KMIP 3.0, and may take
    /// nothing else back.
    pub(crate) reference: bool,
}

impl Made {
    /// `id` as the server gives it: what a request names the object by.
    pub(crate) fn identifier(&self) -> Identifier {
        match self.reference {
            true => Identifier::Reference(self.id.clone()),
            false => Identifier::Id(self.id.clone()),
        }
    }

    /// The type as a ledger writes it.
    pub(crate) fn kind_name(&self) -> &'static str {
        self.kind.map_or("Unknown", |kind| kind.wire_name())
    }
}

/// Where the probe's objects are made and destroyed: one channel at one
/// version, with the settings that work there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    pub channel: Channel,
    pub version: Version,
    pub choice: Choice,
}

impl Place {
    /// Whether `other` is at the same port, and so is the same server: the
    /// one behind the port of TLS and the one behind that of HTTPS may be
    /// two, with an object of each under one identifier.
    pub fn same_server(self, other: Place) -> bool {
        self.channel.is_https() == other.channel.is_https()
    }
}

/// An identifier that the server gave in the answer to a request of the
/// probe that makes an object, and is another's: never to be touched, even
/// if it has the name asked for.
#[derive(Debug, Clone)]
pub(crate) struct Foreign {
    /// The name the probe asked for.
    pub name: String,
    pub id: String,
    /// How it is known.
    pub why: String,
}

/// The identifier of an object in the answer to a request that makes one,
/// or an empty one if the server gave a name, a placeholder or a number in its
/// place: as text it might be the identifier of another object.
pub(crate) fn literal(id: &Identifier) -> Identifier {
    match id {
        Identifier::Id(_) | Identifier::Reference(_) => id.clone(),
        _ => Identifier::Id(String::new()),
    }
}

/// Whether `id` is a *Reference* ([`Made::reference`]).
pub(crate) fn is_reference(id: &Identifier) -> bool {
    matches!(id, Identifier::Reference(_))
}

/// Whether an object can be made now, and told from the others there are.
pub(crate) fn may_make(session: &mut Session) -> Result<(), String> {
    if session.interrupted() {
        return Err("the run was interrupted".into());
    }
    if session.has_seen_too_many() {
        return Err(
            "Locate gave more identifiers than the probe remembers, and an object of its own \
             could not be told from the others"
                .into(),
        );
    }
    Ok(())
}

/// Makes an AES key of 128 bits for encrypting and decrypting, with the
/// next name of the ledger: its identifier and its name.
pub(crate) fn make_key(
    session: &mut Session,
    place: Place,
    ledger: &mut Ledger,
) -> Result<(Identifier, String), String> {
    may_make(session)?;
    let name = ledger.reserve(place)?;
    let request = CreateRequest::new(ObjectType::SymmetricKey).with(|made| {
        made.attributes = vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(128),
            Attribute::CryptographicUsageMask(
                CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
            ),
            Attribute::Name(Name::new(name.clone())),
        ]
    });
    let what = format!("Create (an AES key of 128 bits, named {name})");
    let (number, result) = session.send(
        place.channel,
        place.version,
        &what,
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        false,
    );
    match result {
        Ok(response) => {
            let id = literal(&response.unique_identifier);
            let made = Made {
                id: id.to_string(),
                name: name.clone(),
                what: "an AES key of 128 bits".into(),
                kind: Some(ObjectType::SymmetricKey),
                place: Some(place),
                reference: is_reference(&id),
            };
            claim(session, place, ledger, made, "Create")?;
            Ok((id, name))
        }
        Err(error) => {
            ledger.not_made(&error, &name);
            Err(format!(
                "Create (#{number}): {}",
                answer_of(&error).describe()
            ))
        }
    }
}

/// What *Locate* gave.
struct Located {
    /// The identifiers, each once.
    ids: Vec<Identifier>,
    /// How many more there are, which it did not give, or not as an
    /// identifier.
    more: usize,
    /// Whether these are all, as far as can be known ([`Pages`]).
    is_whole: bool,
}

impl Located {
    /// What the pages gave. They may be as many identifiers as fit in answers.
    fn of(pages: Pages, is_whole: bool) -> Located {
        let mut given = pages.ids.len();
        // The number may count twice one that came twice.
        if !is_whole {
            given = given.max(pages.total.unwrap_or(0));
        }
        let mut ids = pages.ids;
        ids.retain(|id| !id.to_string().is_empty());
        Located {
            more: given - ids.len(),
            ids,
            is_whole,
        }
    }

    fn count(&self) -> usize {
        self.ids.len() + self.more
    }
}

/// The identifiers *Locate* gives for the name `name`, page after page until
/// there are more than `most`, or the number of the request and the answer if
/// the server did not say. They are what the server says, not objects of the
/// probe: see [`find`]. Sent even if the run was interrupted.
fn locate(
    session: &mut Session,
    place: Place,
    name: &str,
    most: usize,
) -> Result<Located, (usize, Answer)> {
    let mut request =
        crate::cases::locate(vec![Attribute::Name(Name::new(name.to_string()))], None);
    let what = format!("Locate (the Name {name})");
    let mut pages = Pages::default();
    loop {
        let (number, result) = session.send(
            place.channel,
            place.version,
            &what,
            &place.choice.forms(place.channel),
            &request,
            place.choice.settings(),
            true,
        );
        let found = result.map_err(|error| (number, answer_of(&error)))?;
        let ids = found.unique_identifiers.iter().map(literal).collect();
        let after = pages.add(ids, found.located_items);
        match after {
            After::Whole => return Ok(Located::of(pages, true)),
            After::Ask(offset) if pages.ids.len() <= most => request.offset_items = Some(offset),
            _ => return Ok(Located::of(pages, false)),
        }
    }
}

/// What the server says of an object.
#[derive(Default)]
struct Told {
    names: Vec<Name>,
    kinds: Vec<Enumerated<ObjectType>>,
    state: Option<State>,
    /// Whether it said a *Name* or an *Object Type* that cannot be read.
    unread: bool,
}

impl Told {
    /// Whether the server says it is destroyed, and keeps its record.
    fn is_destroyed(&self) -> bool {
        matches!(
            self.state,
            Some(State::Destroyed | State::DestroyedCompromised)
        )
    }

    /// Why the object cannot be `made`, if what the server says of it shows
    /// so.
    fn another(&self, made: &Made) -> Option<&'static str> {
        if !self.names.is_empty() && self.names != [Name::new(made.name.as_str())] {
            Some("the server says it has another name")
        } else if let Some(wanted) = made.kind
            && self.kinds.iter().any(|kind| *kind != wanted)
        {
            Some("the server says it is an object of another type")
        } else {
            None
        }
    }

    /// Whether what the server says proves that the object is `made`: its
    /// name and no other, its type, and nothing of either that cannot be
    /// read.
    fn proves(&self, made: &Made) -> bool {
        self.proves_type(made) && self.names == [Name::new(made.name.as_str())]
    }

    /// The same of the type alone.
    fn proves_type(&self, made: &Made) -> bool {
        !self.unread
            && made
                .kind
                .is_some_and(|wanted| self.kinds == [Enumerated::Known(wanted)])
    }
}

/// The *Name*s, the *Object Type* and the *State* the server says the object
/// `id` has, or its answer if it does not say; and the number of the
/// request, sent even if the run was interrupted. `which` is the object in
/// the report's words: an identifier that is not known to be of the probe is
/// somebody's, and is not written there.
fn told_of(
    session: &mut Session,
    place: Place,
    id: &Identifier,
    which: &str,
) -> (usize, Result<Told, Answer>) {
    let request = GetAttributesRequest::default().with(|made| {
        made.unique_identifier = Some(id.clone());
        made.attribute_references = [Tag::Name, Tag::ObjectType, Tag::State]
            .map(|tag| AttributeReference::Standard(tag.into()))
            .to_vec();
    });
    let (number, result) = session.send(
        place.channel,
        place.version,
        &format!("Get Attributes ({which}: its Name, Object Type and State)"),
        &place.choice.forms(place.channel),
        &request,
        // Another attribute that cannot be read does not hide the Name.
        place
            .choice
            .settings()
            .unreadable_attributes(kmipkit::client::UnreadableAttributes::Keep),
        true,
    );
    let told = result.map_err(|error| answer_of(&error)).map(|response| {
        let unread = |tag: Option<Tag>| matches!(tag, Some(Tag::Name | Tag::ObjectType));
        let mut told = Told {
            unread: (response.unread_attributes.iter()).any(|item| unread(item.tag.known())),
            ..Told::default()
        };
        for attribute in response.attributes {
            match attribute {
                Attribute::Name(name) => told.names.push(name),
                Attribute::ObjectType(kind) => told.kinds.push(kind),
                Attribute::State(state) => told.state = state.known(),
                _ => {}
            }
        }
        told
    });
    (number, told)
}

/// Takes `made`, of which the server gave the identifier in the answer to
/// the request that made it (`operation`), as an object of the probe: writes
/// it in the ledger and asks the server for its name and its type. An error
/// if the identifier is of an object that is not the probe's, which nothing
/// may be done to: the one made for this name may be on the server, and is
/// for the cleanup to find. Nothing else may be asked of the server about
/// the object before this says it is the probe's. It is asked at `place`,
/// where it was made.
pub(crate) fn claim(
    session: &mut Session,
    place: Place,
    ledger: &mut Ledger,
    made: Made,
    operation: &str,
) -> Result<(), String> {
    let name = made.name.clone();
    if made.id.is_empty() {
        return Err(format!(
            "the server answered {operation} without the identifier of an object for {name}"
        ));
    }
    let foreign = |why: &str| {
        format!(
            "the identifier in the answer to {operation} is another object's ({why}), which was \
             not touched"
        )
    };
    if session.has_seen(&made.id) || ledger.given_before(&made) {
        let why = foreign("the server had given it before");
        ledger.foreign(&made, why.clone());
        return Err(why);
    }
    // Written first: if the process ends now, the cleanup knows of it, and
    // asks the same.
    let written = ledger.record(made.clone());
    let which = format!("the object {operation} answered for {name}");
    let (number, told) = told_of(session, place, &made.identifier(), &which);
    if let Some(why) = told.ok().and_then(|told| told.another(&made)) {
        let why = foreign(&format!("{why}, #{number}"));
        ledger.foreign(&made, why.clone());
        return Err(why);
    }
    written
}

/// What an object is now.
pub(crate) enum Proved {
    /// The probe's, and its *State* if the server says it.
    Ours(Option<State>),
    /// The server does not have it, or it is destroyed: how it said so.
    Gone(String),
    /// Not known to be the probe's, and why: it is not to be touched.
    No(String),
}

/// Whether `made` is still, or at `place` too, an object of the probe: only
/// if the server says so now.
pub(crate) fn prove(session: &mut Session, place: Place, made: &Made) -> Proved {
    let which = format!("the object the ledger has for {}", made.name);
    let (number, told) = told_of(session, place, &made.identifier(), &which);
    let told = match told {
        Ok(told) => told,
        Err(answer) if answer.says_gone() => {
            return Proved::Gone(format!("already gone (#{number}: {})", answer.describe()));
        }
        Err(answer) => {
            return Proved::No(format!(
                "the server did not say the name of the object the ledger has for it (#{number}: \
                 {}), so it was not touched",
                answer.describe()
            ));
        }
    };
    if let Some(why) = told.another(made) {
        return Proved::No(format!(
            "the identifier the ledger has for it is now another object's ({why}, #{number}), \
             which was not touched"
        ));
    }
    if told.is_destroyed() {
        return Proved::Gone(format!("already destroyed (#{number})"));
    }
    if told.proves(made) {
        return Proved::Ours(told.state);
    }
    let nameless = told.names.is_empty() && told.proves_type(made);
    if !nameless || made.kind != Some(ObjectType::Certificate) {
        return Proved::No(format!(
            "the server does not say exactly the name and the type of the object the ledger has \
             for it (#{number}), so it was not touched"
        ));
    }
    // A certificate is public: reading it is not reading key material.
    let request =
        GetRequest::default().with(|request| request.unique_identifier = Some(made.identifier()));
    let (read, result) = session.send(
        place.channel,
        place.version,
        &format!("Get ({which}, a certificate: its subject)"),
        &place.choice.forms(place.channel),
        &request,
        place.choice.settings(),
        true,
    );
    match result {
        Ok(response) => match &response.object {
            ManagedObject::Certificate(certificate)
                if vendor::is_own_certificate(&certificate.certificate_value, &made.name) =>
            {
                Proved::Ours(told.state)
            }
            _ => Proved::No(format!(
                "the certificate the ledger has for it has no name on the server (#{number}) and \
                 not the subject the probe gives (#{read}), so it was not touched"
            )),
        },
        Err(error) => Proved::No(format!(
            "the certificate the ledger has for it has no name on the server (#{number}) and \
             cannot be read (#{read}: {}), so it was not touched",
            answer_of(&error).describe()
        )),
    }
}

/// Names whose objects may be on the server: the probe asked for them, the
/// answer was lost, and it could not find them, or not prove that what it
/// found is its own.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Lost {
    /// The names, `kmipkit-probe-<run>-<n>`.
    pub names: Vec<String>,
    /// Why it is not known.
    pub why: String,
}

/// What [`find`] found.
#[derive(Default)]
struct Found {
    /// The objects proved to be the probe's, and how destroying each went
    /// ([`destroy`]).
    destroyed: Vec<(Made, bool, String)>,
    /// The names whose objects may be there.
    lost: Vec<Lost>,
    /// How the search went for the names whose object is known: for the
    /// report.
    said: String,
}

/// Why a server cannot be searched by name.
#[derive(Clone)]
struct NoSearch {
    why: String,
    /// Whether it never can: it does not look at the *Name*, or does not have
    /// *Locate*. Otherwise the answer did not come, or says nothing.
    never: bool,
}

/// Whether the server at `place` looks for objects by their name: it is
/// asked for one that no object has.
fn control(session: &mut Session, place: Place, run: &str) -> Result<(), NoSearch> {
    // One is enough to know.
    match locate(session, place, &crate::cases::absent(run), 0) {
        Ok(located) if located.count() == 0 => Ok(()),
        Ok(located) => Err(NoSearch {
            why: format!(
                "this server does not look for objects by their Name: for a name no object has, \
                 Locate gave {}. Nothing Locate gave was used or touched",
                located.count()
            ),
            never: true,
        }),
        Err((number, answer)) => Err(NoSearch {
            why: format!(
                "the server cannot be asked for a name (#{number}: {})",
                answer.describe()
            ),
            never: answer.reason_is(ResultReason::OperationNotSupported),
        }),
    }
}

/// Looks for the objects of `work` by their names, other than those whose
/// identifier is known: the object of a name whose answer was lost, which is
/// destroyed if it is proved to be the probe's; and any other that has the
/// name of one known, which is only reported: the run made one with each
/// name, so that one is not its own.
///
/// An object *Locate* gives is proved to be the probe's when the server,
/// asked for the *Name* and the *Object Type* of that identifier, answers
/// that name and no other, and the type the probe makes with it
/// ([`Told::proves`]), and when nothing else may be it too. If *Locate* finds
/// something for the name no object has ([`crate::cases::absent`]), the
/// server does not look by name, and nothing it gives is used.
fn find(session: &mut Session, work: &ToClean<'_>) -> Found {
    let mut found = Found::default();
    let known = work
        .objects
        .iter()
        .map(|made| (&made.name, made.place.unwrap_or(work.place), true));
    let asked = work
        .asked
        .iter()
        .rev()
        .map(|(name, place)| (name, *place, false));
    let possible = work.possible.iter().map(|name| (name, work.place, false));
    let names: Vec<(&String, Place, bool)> = known.chain(asked).chain(possible).collect();
    if names.is_empty() {
        return found;
    }
    let mut controls: Vec<(Place, Result<(), NoSearch>)> = Vec::new();
    let mut cannot: Option<String> = None;
    for (name, place, is_known) in names {
        let at = controls.iter().position(|(at, _)| *at == place);
        let at = at.unwrap_or_else(|| {
            controls.push((place, control(session, place, work.run)));
            controls.len() - 1
        });
        if let Err(no) = controls[at].1.clone() {
            // Its object was destroyed and is checked by its identifier:
            // where no search is possible there is nothing else to ask.
            if !(is_known && no.never) {
                match found.lost.iter_mut().find(|lost| lost.why == no.why) {
                    Some(lost) => lost.names.push(name.clone()),
                    None => found.lost.push(Lost {
                        names: vec![name.clone()],
                        why: no.why.clone(),
                    }),
                }
            }
            cannot = Some(no.why);
            continue;
        }
        if let Some(why) = search(session, work, name, place, is_known, &mut found.destroyed) {
            found.lost.push(Lost {
                names: vec![name.clone()],
                why,
            });
        }
    }
    found.said = match cannot {
        Some(why) => format!("They could not be looked for by their names too: {why}."),
        None => "Then Locate was asked for each of their names, to see that no other object has \
                 one."
            .into(),
    };
    found
}

/// Looks for `name` at `place`, as [`find`] says: the object proved to be the
/// probe's is destroyed, and added to `destroyed`; or why one may be left.
fn search(
    session: &mut Session,
    work: &ToClean<'_>,
    name: &String,
    place: Place,
    is_known: bool,
    destroyed: &mut Vec<(Made, bool, String)>,
) -> Option<String> {
    // A server may list the record of an object already destroyed. And what
    // was once known to be another's is not the probe's for its name.
    let known: HashSet<&String> = (work.objects.iter().map(|made| &made.id))
        .chain(work.foreign.iter().map(|foreign| &foreign.id))
        .collect();
    let located = match locate(session, place, name, known.len() + MAX_ASKED) {
        Ok(located) => located,
        Err((number, answer)) => {
            return Some(format!(
                "the server did not say whether it has it (#{number}: {})",
                answer.describe()
            ));
        }
    };
    let others: Vec<&Identifier> = (located.ids.iter())
        .filter(|id| !known.contains(&id.to_string()))
        .collect();
    let count = others.len() + located.more;
    // Of those asked: proved to be the probe's, known to be another's (it
    // has another name), and the rest, which may be either.
    let mut ours = Vec::new();
    let mut of_others = 0;
    for (n, id) in others.iter().take(MAX_ASKED).enumerate() {
        let made = Made {
            id: id.to_string(),
            name: name.clone(),
            what: "an object found by its name".into(),
            kind: kind_of(name),
            place: Some(place),
            reference: is_reference(id),
        };
        let which = format!("object {} of {count} that Locate gave", n + 1);
        match told_of(session, place, id, &which).1 {
            Ok(told) if told.proves(&made) => ours.push(made),
            Ok(told)
                if !told.unread
                    && !told.names.is_empty()
                    && !told.names.iter().any(|told| told.value == *name) =>
            {
                of_others += 1;
            }
            _ => {}
        }
    }
    let doubtful = count - ours.len() - of_others;
    if doubtful > 0 {
        return Some(format!(
            "of {count} that Locate gave for it, {doubtful} cannot be told to be the probe's or \
             another's (the server did not say exactly their Name and the type the probe makes, \
             or they are too many): they were not touched"
        ));
    }
    if !located.is_whole {
        return Some(format!(
            "Locate gave {count} for it, and nothing it said shows that they are all: the server \
             may have others, and nothing was touched"
        ));
    }
    match &ours[..] {
        [_, ..] if is_known => Some(format!(
            "the run made one object with that name, and the server has {} more with it, perhaps \
             of another run with the same identifier: not touched",
            ours.len()
        )),
        [_, _, ..] => Some(format!(
            "{} objects have that name and the run made one, so it cannot be told which: they \
             were not touched",
            ours.len()
        )),
        [made] => {
            let (done, how) = destroy(session, place, made);
            destroyed.push((made.clone(), done, how));
            None
        }
        [] if is_known => None,
        [] if of_others > 0 => Some(format!(
            "Locate gave {of_others} for it, with other names: they are not the probe's, and they \
             were not touched"
        )),
        [] if work.asked.iter().any(|(asked, _)| asked == name) => Some(
            "Locate finds nothing with that name, but not every server keeps the name of every \
             object"
                .into(),
        ),
        [] => None,
    }
}

/// What is known of an object after the cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Remains {
    /// The server knows nothing of it: *Get* and *Get Attributes* say
    /// *Item Not Found*, and *Locate* by its name finds nothing.
    Nothing,
    /// The server keeps a record of it in the state *Destroyed* (and its
    /// attributes), and gives nothing that can be used: what KMIP allows a
    /// server to keep after *Destroy* (see the guide).
    DestroyedRecord(String),
    /// *Get* gives nothing, and the server does not say whether it keeps
    /// a record: what it answered.
    Unusable(String),
    /// It is still there and can be used: the cleanup failed. Why.
    Left(String),
}

/// One object of the run after the cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The object.
    pub made: Made,
    /// What the server answered to *Destroy* (and *Revoke*), in words.
    pub destroy: String,
    /// What remains of it.
    pub remains: Remains,
}

/// What the cleanup has to see to.
pub(crate) struct ToClean<'a> {
    /// The run.
    pub run: &'a str,
    /// Where to ask for what does not say where it was made.
    pub place: Place,
    /// The objects of the ledger, in the order they were made.
    pub objects: &'a [Made],
    /// Whether they were read from a ledger file, and so have to be proved
    /// to be the probe's ([`prove`]); else [`claim`] took them.
    pub from_file: bool,
    /// The names whose answer gave the identifier of another object.
    pub foreign: &'a [Foreign],
    /// The names asked for whose answer was lost, and where.
    pub asked: &'a [(String, Place)],
    /// The names that may have been asked for.
    pub possible: &'a [String],
    /// The names of the objects that are not asked for at the port they were
    /// made at: that there are none there does not say that they are gone.
    pub elsewhere: &'a [String],
}

/// What the cleanup did.
#[derive(Default)]
pub(crate) struct Cleaned {
    /// Every object of the probe's, and what remains of it.
    pub objects: Vec<Checked>,
    /// The names whose objects may be there.
    pub lost: Vec<Lost>,
    /// How the search by name went, for the report.
    pub by_name: String,
}

/// Destroys the objects of `work`, newest first, revoking one the server
/// will not destroy while it is active; then those that [`find`] proves to
/// be of its names; and says what remains of each, and the names whose
/// objects may be there. Requests are sent even if the run was interrupted.
pub(crate) fn clean(session: &mut Session, work: &ToClean<'_>) -> Cleaned {
    let mut lost = Vec::new();
    let mut destroyed = Vec::new();
    for made in work.objects.iter().rev() {
        let place = made.place.unwrap_or(work.place);
        if work.from_file {
            match prove(session, place, made) {
                Proved::Ours(_) => {}
                Proved::Gone(how) if work.elsewhere.contains(&made.name) => {
                    lost.push(Lost {
                        names: vec![made.name.clone()],
                        why: format!(
                            "the server does not answer at the port it was made at, and at the \
                             other it is {how}"
                        ),
                    });
                    continue;
                }
                Proved::Gone(how) => {
                    destroyed.push((made.clone(), true, how));
                    continue;
                }
                Proved::No(why) => {
                    lost.push(Lost {
                        names: vec![made.name.clone()],
                        why,
                    });
                    continue;
                }
            }
        }
        let (done, how) = destroy(session, place, made);
        destroyed.push((made.clone(), done, how));
    }
    let found = find(session, work);
    lost.extend(found.lost);
    destroyed.extend(found.destroyed);
    for Foreign { name, why, .. } in work.foreign {
        if destroyed.iter().any(|(made, _, _)| made.name == *name) {
            continue; // the one that was made, found by its name
        }
        // With what the search said of it.
        let mut why = why.clone();
        for other in &mut lost {
            let before = other.names.len();
            other.names.retain(|known| known != name);
            if other.names.len() < before {
                why = format!("{why}; {}", other.why);
            }
        }
        lost.retain(|lost| !lost.names.is_empty());
        lost.push(Lost {
            names: vec![name.clone()],
            why,
        });
    }
    let objects = destroyed
        .into_iter()
        .map(|(made, done, destroy)| Checked {
            remains: remains(session, made.place.unwrap_or(work.place), &made, done),
            made,
            destroy,
        })
        .collect();
    Cleaned {
        objects,
        lost,
        by_name: found.said,
    }
}

/// *Destroy*, and if the server refuses it because the object is active,
/// *Revoke* (*Cessation of Operation*) and *Destroy* again: whether the
/// server said the object is gone, and how it went. After any other failure
/// the first may have been done, and the identifier be another's by now: no
/// more is asked unless the object is proved again to be the probe's.
fn destroy(session: &mut Session, place: Place, made: &Made) -> (bool, String) {
    let id = &made.id;
    let destroy = DestroyRequest::default()
        .with(|request| request.unique_identifier = Some(made.identifier()));
    let what = format!("Destroy ({id}, the probe's own)");
    let (number, first) = change(session, place, &what, &destroy);
    if first == Answer::Done {
        return (true, format!("destroyed (#{number})"));
    }
    let mut how = format!("#{number}: {}", first.describe());
    if first.says_gone() {
        return (true, format!("already gone ({how})"));
    }
    let mut revokes = true;
    if !first.reason_is(ResultReason::WrongKeyLifecycleState) {
        let refused = matches!(first, Answer::Refused { .. });
        match prove(session, place, made) {
            Proved::Ours(None | Some(State::Active)) => {}
            // Refused for something that Revoke does not change.
            Proved::Ours(_) if refused => return (false, format!("not destroyed ({how})")),
            Proved::Ours(_) => revokes = false,
            Proved::Gone(now) => return (true, format!("{now}, after Destroy ({how})")),
            Proved::No(why) => {
                return (
                    false,
                    format!("not known to be destroyed ({how}), and not asked again: {why}"),
                );
            }
        }
    }
    if revokes {
        let revoke = RevokeRequest::default().with(|request| {
            request.unique_identifier = Some(made.identifier());
            request.revocation_reason = Some(RevocationReason::new(
                RevocationReasonCode::CessationOfOperation,
            ));
        });
        let what = format!("Revoke ({id}, the probe's own; Cessation of Operation)");
        let (number, revoked) = change(session, place, &what, &revoke);
        how = format!("{how}; #{number}: {}", revoked.describe());
    }
    let after = if revokes { "after Revoke" } else { "again" };
    let what = format!("Destroy ({id}, the probe's own, {after})");
    let (number, last) = change(session, place, &what, &destroy);
    how = format!("{how}; #{number}: {}", last.describe());
    if last == Answer::Done || last.says_gone() {
        (true, format!("destroyed {after} ({how})"))
    } else {
        (false, format!("not destroyed ({how})"))
    }
}

/// Sends `request`, which changes an object of the probe's, at `place`, even
/// if the run was interrupted: its number and the answer.
fn change<O: Operation<Response: 'static>>(
    session: &mut Session,
    place: Place,
    what: &str,
    request: &O,
) -> (usize, Answer) {
    let (number, result) = session.send(
        place.channel,
        place.version,
        what,
        &place.choice.forms(place.channel),
        request,
        place.choice.settings(),
        true,
    );
    (
        number,
        result.map_or_else(|error| answer_of(&error), |_| Answer::Done),
    )
}

/// What remains of `made`: *Get* must give nothing; *Get Attributes* says
/// whether a record is kept, and in which state. `destroyed` is whether
/// the server answered *Destroy* with success: if not, only an answer that
/// says the object is gone counts.
fn remains(session: &mut Session, place: Place, made: &Made, destroyed: bool) -> Remains {
    let settings = place.choice.settings();
    let forms = place.choice.forms(place.channel);
    let get =
        GetRequest::default().with(|request| request.unique_identifier = Some(made.identifier()));
    let what = format!("Get ({}, after the cleanup)", made.id);
    let (got, result) = session.send(
        place.channel,
        place.version,
        &what,
        &forms,
        &get,
        settings,
        true,
    );
    // Nothing of the answer is kept: only whether the object was given.
    let gave = match result {
        Ok(_) => Answer::Done,
        Err(error) => answer_of(&error),
    };
    let request = GetAttributesRequest::default().with(|request| {
        request.unique_identifier = Some(made.identifier());
        request.attribute_references = vec![AttributeReference::Standard(Tag::State.into())];
    });
    let what = format!("Get Attributes ({}, its State, after the cleanup)", made.id);
    let (asked, result) = session.send(
        place.channel,
        place.version,
        &what,
        &forms,
        &request,
        // A record may have attributes the client cannot read.
        place
            .choice
            .settings()
            .unreadable_attributes(kmipkit::client::UnreadableAttributes::Keep),
        true,
    );
    let (state, unread) = match &result {
        Ok(response) => (
            response
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    Attribute::State(state) => Some(*state),
                    _ => None,
                }),
            !response.unread_attributes.is_empty(),
        ),
        Err(_) => (None, false),
    };
    let attributes = match &result {
        Ok(_) => Answer::Done,
        Err(error) => answer_of(error),
    };
    match &gave {
        Answer::Done => return Remains::Left(format!("Get still gives the object (#{got})")),
        // The server refused: it gives nothing.
        Answer::Refused { .. } => {}
        other => {
            return Remains::Left(format!(
                "it could not be checked: Get: {} (#{got})",
                other.describe()
            ));
        }
    }
    // A refusal of Get is not enough: the server may refuse it for a key that
    // can be used and not be read.
    let said_gone = destroyed || gave.says_gone();
    match (attributes, state) {
        (Answer::Done, Some(state))
            if matches!(
                state.known(),
                Some(State::Destroyed | State::DestroyedCompromised)
            ) =>
        {
            Remains::DestroyedRecord(format!(
                "Get Attributes answers State {state} (#{asked}); Get gives nothing (#{got})"
            ))
        }
        (Answer::Done, Some(state)) => Remains::Left(format!("its State is {state} (#{asked})")),
        (Answer::Done, None) if said_gone && unread => Remains::Unusable(format!(
            "Get gives nothing (#{got}); Get Attributes answers a State that cannot be read \
             (#{asked})"
        )),
        (Answer::Done, None) if said_gone => Remains::DestroyedRecord(format!(
            "Get Attributes answers, without a State (#{asked}); Get gives nothing (#{got})"
        )),
        (answer, _) if answer.says_gone() => Remains::Nothing,
        // An answer that was lost or cannot be read says nothing.
        (answer @ Answer::Refused { .. }, _) if said_gone => Remains::Unusable(format!(
            "Get gives nothing (#{got}); Get Attributes: {} (#{asked})",
            answer.describe()
        )),
        (answer, _) if gave.says_gone() => Remains::Unusable(format!(
            "Get gives nothing (#{got}); Get Attributes: {} (#{asked})",
            answer.describe()
        )),
        (answer, _) => Remains::Left(format!(
            "{}: Get: {} (#{got}); Get Attributes: {} (#{asked})",
            if destroyed {
                "whether it is gone could not be checked"
            } else {
                "the server did not destroy it, and does not say it is gone"
            },
            gave.describe(),
            answer.describe()
        )),
    }
}

impl Remains {
    /// What the server answered, in words.
    pub fn describe(&self) -> &str {
        match self {
            Remains::Nothing => "the server knows nothing of it",
            Remains::DestroyedRecord(how) | Remains::Unusable(how) | Remains::Left(how) => how,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As many identifiers as fit in an answer, one of them twice.
    #[test]
    fn a_long_answer_is_read_at_once() {
        const MANY: usize = 900_000;
        let ids = (0..MANY)
            .chain([7])
            .map(|id| Identifier::Id(id.to_string()));
        let empty = [
            literal(&Identifier::placeholder()),
            Identifier::Reference(String::new()),
        ];
        let ids = ids.chain(empty).collect();
        let start = std::time::Instant::now();
        let mut pages = Pages::default();
        pages.add(ids, Some(MANY as i32 + 6));
        let located = Located::of(pages, false);
        assert!(start.elapsed().as_secs() < 60);
        assert_eq!((located.ids.len(), located.more), (MANY, 6));
    }

    /// An identifier of another kind is not turned into one of an object.
    #[test]
    fn only_an_identifier_is_one() {
        for id in [
            Identifier::Id("7".into()),
            Identifier::Reference("7".into()),
        ] {
            assert_eq!(literal(&id), id);
        }
        for other in [
            Identifier::Index(7),
            Identifier::Name("7".into()),
            Identifier::placeholder(),
        ] {
            assert_eq!(literal(&other), "".into(), "{other:?}");
        }
    }
}
