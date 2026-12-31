//! The requests that measure how a request is written, each of which
//! creates and changes nothing on the server: *Query*, *Locate* of a name
//! no object has, *Get* and *Get Attributes* of an object that does not
//! exist. What tells a form the server reads from one it refuses is the
//! answer: the same request in TTLV, which has no forms, is answered in
//! some way (nothing found, *Item Not Found*); the request in JSON or XML
//! is read if it is answered the same way, and refused as written if it is
//! answered otherwise (*Invalid Message*, an HTTP error, an answer that
//! cannot be read).
//!
//! Each setting has a corpus of these: two masks (of one bit and of
//! several), enumeration values whose names have an underscore and the
//! *ID Placeholder*, and so on ([`Case::of`]). None of them names an object
//! that exists, so none can act on one that is not the probe's: the server is
//! asked first whether there is one ([`get_absent`]), and if there is nothing
//! is measured.

use kmipkit::Version;
use kmipkit::client::UnreadableAttributes;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::operations::{
    AttributeReference, GetAttributesRequest, GetRequest, LocateRequest, QueryRequest,
};
use kmipkit::spec::{CertificateType, CryptographicUsageMask, KeyFormatType, QueryFunction, Tag};

use crate::knobs::{Choice, Knob};
use crate::objects::Place;
use crate::session::{Answer, Session};
use crate::wire::Channel;

/// The time of the Date-Time a request has: 2001-01-01T00:00:00Z, the time
/// of the examples of KMIP's test cases.
const A_DATE: i64 = 978_307_200;

/// One request that creates nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Case {
    /// *Query* of the operations and the object types.
    Query,
    /// *Locate* by a *Name* no object has.
    LocateName,
    /// The same, and a *Cryptographic Usage Mask* of one bit.
    LocateMaskOne,
    /// The same, and a mask of two bits.
    LocateMaskSeveral,
    /// *Get* of an object that does not exist.
    Get,
    /// The same, as *PKCS#8* (`PKCS_8`).
    GetPkcs8,
    /// *Locate* by the *Name* and a *Certificate Type* *X.509* (`X_509`).
    LocateX509,
    /// In one message, *Locate* by a name, then *Get Attributes* (its
    /// *State*) of the *ID Placeholder*: an enumeration value as the
    /// *Unique Identifier*. The name is that of the probe's own key, which
    /// the *Locate* sets the placeholder to; without one (`--read-only`),
    /// a name no object has, which sets nothing, and the server refuses
    /// it in TTLV too: the case then measures nothing.
    Placeholder,
    /// *Locate* by the *Name*, with *Maximum Items* (an Integer).
    LocateMaximum,
    /// *Locate* by the *Name* and an *Activation Date* (a Date-Time).
    LocateDate,
}

impl Case {
    /// The requests that measure `knob`.
    pub fn of(knob: Knob) -> &'static [Case] {
        match knob {
            Knob::TagNames => &[Case::LocateName, Case::Query],
            Knob::EnumerationNames => &[Case::GetPkcs8, Case::LocateX509, Case::Placeholder],
            Knob::MaskNames => &[Case::LocateMaskOne, Case::LocateMaskSeveral],
            Knob::JsonNumbers => &[Case::LocateMaximum],
            Knob::JsonDateTimes => &[Case::LocateDate],
            Knob::StructureTypes => &[Case::Query, Case::LocateName],
            Knob::XmlNamespace => &[Case::Query],
            _ => &[],
        }
    }

    /// The same request without what it measures, whose answer says what the
    /// server answers to this one if it reads it. `None`: nothing is left
    /// without it, and one that is read is done.
    pub fn without_it(self) -> Option<Case> {
        match self {
            Case::GetPkcs8 => Some(Case::Get),
            Case::LocateMaskOne
            | Case::LocateMaskSeveral
            | Case::LocateX509
            | Case::LocateMaximum
            | Case::LocateDate => Some(Case::LocateName),
            Case::Query | Case::LocateName | Case::Get | Case::Placeholder => None,
        }
    }

    /// What it asks, in a few words, for the report.
    pub fn label(self) -> &'static str {
        match self {
            Case::Query => "Query (operations, object types)",
            Case::LocateName => "Locate (a Name no object has)",
            Case::LocateMaskOne => "Locate (the Name; a mask of one bit, Encrypt)",
            Case::LocateMaskSeveral => "Locate (the Name; a mask of two bits, Encrypt|Decrypt)",
            Case::Get => "Get (an object that does not exist)",
            Case::GetPkcs8 => "Get (an object that does not exist; Key Format Type PKCS_8)",
            Case::LocateX509 => "Locate (the Name; Certificate Type X_509)",
            Case::Placeholder => {
                "Locate (a Name) and Get Attributes (the ID Placeholder; State) in one message"
            }
            Case::LocateMaximum => "Locate (the Name; Maximum Items 1)",
            Case::LocateDate => "Locate (the Name; Activation Date 2001-01-01)",
        }
    }

    /// Sends it over `channel` in `version` with `choice`: its number and
    /// the answer. `object` is the name of the probe's own key, if there
    /// is one.
    pub fn sends(
        self,
        session: &mut Session,
        channel: Channel,
        version: Version,
        choice: Choice,
        run: &str,
        object: Option<&str>,
    ) -> (usize, Answer) {
        let absent = absent(run);
        let name = || Attribute::Name(Name::new(absent.clone()));
        let what = self.label();
        let forms = choice.forms(channel);
        let settings = choice.settings();
        match self {
            Case::Query => {
                let request = QueryRequest::default().with(|made| {
                    made.query_functions = vec![
                        QueryFunction::QueryOperations.into(),
                        QueryFunction::QueryObjects.into(),
                    ]
                });
                answer(session.send(channel, version, what, &forms, &request, settings, false))
            }
            Case::Placeholder => {
                let name = object.map_or_else(|| absent.clone(), str::to_string);
                let locate = locate(vec![Attribute::Name(Name::new(name))], None);
                let request = GetAttributesRequest::default().with(|made| {
                    made.unique_identifier = Some(Identifier::placeholder());
                    made.attribute_references =
                        vec![AttributeReference::Standard(Tag::State.into())];
                });
                // What is measured is how the request is written: an
                // attribute of the answer that cannot be read is set apart.
                let settings = settings.unreadable_attributes(UnreadableAttributes::Keep);
                answer(
                    session.send_pair(channel, version, what, &forms, &locate, &request, settings),
                )
            }
            Case::Get | Case::GetPkcs8 => {
                let format = (self == Case::GetPkcs8).then_some(KeyFormatType::Pkcs8);
                let request = GetRequest::default().with(|made| {
                    made.unique_identifier = Some(absent.clone().into());
                    made.key_format_type = format.map(Into::into);
                });
                answer(session.send(channel, version, what, &forms, &request, settings, false))
            }
            Case::LocateName
            | Case::LocateMaskOne
            | Case::LocateMaskSeveral
            | Case::LocateX509
            | Case::LocateMaximum
            | Case::LocateDate => {
                let mut attributes = vec![name()];
                let mut maximum_items = None;
                match self {
                    Case::LocateMaskOne => {
                        attributes.push(Attribute::CryptographicUsageMask(
                            CryptographicUsageMask::ENCRYPT,
                        ));
                    }
                    Case::LocateMaskSeveral => {
                        attributes.push(Attribute::CryptographicUsageMask(
                            CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
                        ));
                    }
                    Case::LocateX509 => {
                        attributes.push(Attribute::CertificateType(CertificateType::X509.into()));
                    }
                    Case::LocateMaximum => maximum_items = Some(1),
                    Case::LocateDate => attributes.push(Attribute::ActivationDate(A_DATE)),
                    _ => {}
                }
                let request = locate(attributes, maximum_items);
                answer(session.send(channel, version, what, &forms, &request, settings, false))
            }
        }
    }
}

/// What the server made of a request: its number and the answer.
fn answer<T>((number, result): (usize, Result<T, kmipkit::Error>)) -> (usize, Answer) {
    (
        number,
        match result {
            Ok(_) => Answer::Done,
            Err(error) => crate::session::answer_of(&error),
        },
    )
}

/// *Locate* by `attributes`, with at most `maximum_items` found.
pub(crate) fn locate(attributes: Vec<Attribute>, maximum_items: Option<i32>) -> LocateRequest {
    LocateRequest::default().with(|made| {
        made.maximum_items = maximum_items;
        made.attributes = attributes;
    })
}

/// *Get Attributes* (its *State*) at `place` of the identifier no object has
/// ([`absent`]): the only request sent with it until the server has said that
/// there is none.
pub(crate) fn get_absent(session: &mut Session, place: Place, run: &str) -> (usize, Answer) {
    let request = GetAttributesRequest::default().with(|made| {
        made.unique_identifier = Some(absent(run).into());
        made.attribute_references = vec![AttributeReference::Standard(Tag::State.into())];
    });
    answer(
        session.send(
            place.channel,
            place.version,
            "Get Attributes (an object that does not exist)",
            &place.choice.forms(place.channel),
            &request,
            // One that cannot be read is of an object too.
            place
                .choice
                .settings()
                .unreadable_attributes(UnreadableAttributes::Keep),
            false,
        ),
    )
}

/// The name and identifier no object has: those of the probe's objects
/// end with a number from 1.
pub(crate) fn absent(run: &str) -> String {
    format!("kmipkit-probe-{run}-0")
}
