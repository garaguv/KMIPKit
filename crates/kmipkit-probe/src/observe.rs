//! What the probe sees of a server that no setting changes: what it answers
//! to each *Query Function*, which of the operations it lists it has,
//! whether the KMIP versions it lists are those it answers in, whether it
//! takes two operations in one message, whether *Locate* looks at the name
//! it is asked for, and which attributes it sends otherwise than KMIP
//! defines them. None of it decides a setting or changes how a run ends: it
//! tells a person what to expect before a program meets it.
//!
//! Nothing here creates or changes anything (`--read-only` does all of it
//! but the attributes, which need an object): an operation that acts on an
//! object is asked to act on one that does not exist, whose answer already
//! tells an operation the server has from one it does not.

use std::fmt::Write as _;

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Name};
use kmipkit::protocol::operations::{
    AttributeReference, CheckRequest, DecryptRequest, EncryptRequest, GetAttributeListRequest,
    GetAttributesRequest, GetConstraintsRequest, GetRequest, HashRequest, MacRequest,
    MacVerifyRequest, ObtainLeaseRequest, PingRequest, QueryRequest, QueryResponse,
    RngRetrieveRequest, ServerInformation, SignRequest, SignatureVerifyRequest, ValidateRequest,
};
use kmipkit::spec::{
    CryptographicUsageMask, Enumeration, HashingAlgorithm, KeyFormatType, Mask, Operation,
    ProtectionStorageMask, QueryFunction, ResultReason, Tag,
};
use kmipkit::ttlv::Ttlv;

use crate::Reached;
use crate::cases::{absent, locate};
use crate::objects::Place;
use crate::session::{Answer, Session, answer_of, reason_name};
use crate::wire::Channel;

/// What KMIP says of something the probe saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// It is as KMIP says.
    AsStandard,
    /// It is not.
    Deviates,
    /// The server does not have it and says so, as KMIP allows.
    NotSupported,
    /// The answer does not tell: a permission the probe does not have, a
    /// connection that failed.
    Unclear,
}

impl Verdict {
    /// The verdict in the report's words.
    pub fn describe(self) -> &'static str {
        match self {
            Verdict::AsStandard => "as KMIP says",
            Verdict::Deviates => "departs from KMIP",
            Verdict::NotSupported => "not supported",
            Verdict::Unclear => "not clear",
        }
    }
}

/// Something seen of the server that no setting changes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Observation {
    /// What was looked at, by its name in KMIP: `Query Extension Map`,
    /// `Encrypt`, `Protocol versions`.
    pub subject: String,
    /// The channel it was seen on.
    pub channel: Channel,
    /// The KMIP version of the messages.
    pub version: Version,
    /// What KMIP says of it.
    pub verdict: Verdict,
    /// What was seen, in one line.
    pub text: String,
    /// The numbers of the requests that show it, as the report lists them.
    pub evidence: Vec<usize>,
}

impl Observation {
    /// All of it in one line.
    pub fn describe(&self) -> String {
        format!(
            "{} ({}, KMIP {}): {}",
            self.subject,
            self.channel.label(),
            self.version,
            self.text
        )
    }
}

/// The most characters of what was seen: a server may list hundreds of
/// things.
const MAX_TEXT: usize = 2000;

/// `items` in one line, without what would break it.
fn listed(items: impl IntoIterator<Item = String>) -> String {
    let mut text = String::new();
    for item in items {
        if !text.is_empty() {
            text.push_str(", ");
        }
        text.push_str(&item);
    }
    if text.is_empty() {
        return "nothing".into();
    }
    line(&text)
}

fn line(text: &str) -> String {
    crate::output::cut(&crate::output::one_line(text), MAX_TEXT)
}

/// The versions each channel lists in its answers to *Discover Versions*,
/// against those it answers in: `reached` has both, and nothing is sent.
pub(crate) fn versions(reached: &Reached) -> Vec<Observation> {
    let mut seen = Vec::new();
    for (channel, asked) in &reached.asked {
        let Ok(asked) = asked else { continue };
        let answered = reached.versions(*channel);
        let Some(newest) = answered.first().copied() else {
            continue;
        };
        for each in asked.iter().filter(|each| each.answer == Answer::Done) {
            let mut wrong = Vec::new();
            for version in &answered {
                if !each.listed.contains(&version.to_string()) {
                    wrong.push(format!("does not list {version}, in which it answers"));
                }
            }
            for other in asked {
                let name = other.version.to_string();
                if each.listed.contains(&name) && !answered.contains(&other.version) {
                    wrong.push(format!("lists {name}, in which it does not answer"));
                }
            }
            // In the version they agreed on, or where something is wrong:
            // the same thing is not said once per version.
            if each.version != newest && wrong.is_empty() {
                continue;
            }
            let mut text = format!("lists {}", listed(each.listed.iter().cloned()));
            if !wrong.is_empty() {
                let _ = write!(text, "; it {}", wrong.join(", and "));
            }
            seen.push(Observation {
                subject: "Protocol versions".into(),
                channel: *channel,
                version: each.version,
                verdict: if wrong.is_empty() {
                    Verdict::AsStandard
                } else {
                    Verdict::Deviates
                },
                text,
                evidence: vec![each.number],
            });
        }
    }
    seen
}

/// The attributes of the probe's own key, as the server answered `answer`
/// with those of `unread` set apart.
pub(crate) fn attributes(
    channel: Channel,
    version: Version,
    evidence: Vec<usize>,
    answer: &Answer,
    unread: Vec<Ttlv>,
) -> Observation {
    let (verdict, text) = match answer {
        Answer::Done if unread.is_empty() => (
            Verdict::AsStandard,
            "every attribute of a key is as KMIP defines it".to_string(),
        ),
        Answer::Done => (
            Verdict::Deviates,
            format!(
                "sends of a key, otherwise than KMIP {version} defines them: {}",
                listed(unread.iter().map(|item| item.tag.to_string()))
            ),
        ),
        Answer::Unreadable(_) => (Verdict::Deviates, line(&answer.describe())),
        _ => (Verdict::Unclear, line(&answer.describe())),
    };
    Observation {
        subject: "Attributes of an object".into(),
        channel,
        version,
        verdict,
        text,
        evidence,
    }
}

/// Asks the server at `place` in `version`, with requests that create and
/// change nothing. `get_absent` is what [`crate::cases::get_absent`] gave
/// there, if it was asked.
pub(crate) fn server(
    session: &mut Session,
    place: Place,
    version: Version,
    run: &str,
    get_absent: Option<(usize, Answer)>,
) -> Vec<Observation> {
    let mut look = Look {
        session,
        place,
        version,
        absent: absent(run),
        get_absent,
        seen: Vec::new(),
    };
    let claimed = look.query();
    look.two_in_one();
    look.locate();
    look.operations(claimed.as_deref());
    look.seen
}

struct Look<'a> {
    session: &'a mut Session,
    place: Place,
    version: Version,
    /// The identifier and name no object has.
    absent: String,
    /// The number and the answer of *Get Attributes* of it, if it was asked.
    get_absent: Option<(usize, Answer)>,
    seen: Vec<Observation>,
}

impl Look<'_> {
    fn push(&mut self, subject: &str, verdict: Verdict, text: &str, evidence: Vec<usize>) {
        self.seen.push(Observation {
            subject: subject.into(),
            channel: self.place.channel,
            version: self.version,
            verdict,
            text: line(text),
            evidence,
        });
    }

    fn send<O: kmipkit::protocol::operations::Operation<Response: 'static>>(
        &mut self,
        what: &str,
        request: &O,
    ) -> (usize, Result<O::Response, kmipkit::Error>) {
        let Place {
            channel, choice, ..
        } = self.place;
        self.session.send(
            channel,
            self.version,
            what,
            &choice.forms(channel),
            request,
            choice.settings(),
            false,
        )
    }

    /// Every *Query Function* of the version, each in a request of its own:
    /// a server that does not answer one, or whose answer to it cannot be
    /// read, still shows the others. The operations it lists, if it does.
    fn query(&mut self) -> Option<Vec<Operation>> {
        let mut claimed = None;
        for entry in QueryFunction::ENTRIES {
            if !entry.versions.contains(self.version) || self.session.interrupted() {
                continue;
            }
            let request =
                QueryRequest::default().with(|made| made.query_functions = vec![entry.item.into()]);
            let (number, result) = self.send(&format!("Query ({})", entry.name), &request);
            let (verdict, text) = match result {
                Ok(answer) => {
                    if entry.item == QueryFunction::QueryOperations {
                        claimed = Some(
                            answer
                                .operations
                                .iter()
                                .filter_map(|operation| operation.known())
                                .collect(),
                        );
                    }
                    answered(entry.item, &answer)
                }
                // KMIP has an answer for a server without any: an empty one
                // (2.1 6.1.40: "the response payload is empty if there are no
                // values to return").
                Err(error) => match answer_of(&error) {
                    answer @ (Answer::Refused { .. } | Answer::Unreadable(_) | Answer::Http(_)) => {
                        (Verdict::Deviates, answer.describe())
                    }
                    answer => (Verdict::Unclear, answer.describe()),
                },
            };
            self.push(entry.name, verdict, &text, vec![number]);
        }
        claimed
    }

    /// Two operations in one message.
    fn two_in_one(&mut self) {
        if self.session.interrupted() {
            return;
        }
        let query = |function: QueryFunction| {
            QueryRequest::default().with(|made| made.query_functions = vec![function.into()])
        };
        let Place {
            channel, choice, ..
        } = self.place;
        let (number, result) = self.session.send_pair(
            channel,
            self.version,
            "Query (Operations) and Query (Objects) in one message",
            &choice.forms(channel),
            &query(QueryFunction::QueryOperations),
            &query(QueryFunction::QueryObjects),
            choice.settings(),
        );
        let (verdict, text) = match result {
            Ok(_) => (Verdict::AsStandard, "both were answered".to_string()),
            Err(error) => match answer_of(&error) {
                answer @ (Answer::Failed(_) | Answer::NotSent(_)) => {
                    (Verdict::Unclear, answer.describe())
                }
                answer => (Verdict::Deviates, answer.describe()),
            },
        };
        self.push(
            "Several operations in one message",
            verdict,
            &text,
            vec![number],
        );
    }

    /// *Locate* by a name no object has.
    fn locate(&mut self) {
        if self.session.interrupted() {
            return;
        }
        let request = locate(
            vec![Attribute::Name(Name::new(self.absent.clone()))],
            Some(1),
        );
        let (number, result) = self.send("Locate (a Name no object has)", &request);
        let (verdict, text) = match result {
            Ok(found) if found.unique_identifiers.is_empty() => (
                Verdict::AsStandard,
                "a name no object has finds nothing".to_string(),
            ),
            Ok(_) => (
                Verdict::Deviates,
                "a name no object has finds an object: the name is not looked at".to_string(),
            ),
            Err(error) => {
                let answer = answer_of(&error);
                let verdict = match &answer {
                    Answer::Unreadable(_) => Verdict::Deviates,
                    answer if answer.says_gone() => Verdict::Deviates,
                    answer if unsupported(answer) => Verdict::NotSupported,
                    _ => Verdict::Unclear,
                };
                (verdict, answer.describe())
            }
        };
        self.push("Locate by Name", verdict, &text, vec![number]);
    }

    /// The operations that can be asked for without creating or changing
    /// anything, against those the server lists (`claimed`, if it listed
    /// any).
    fn operations(&mut self, claimed: Option<&[Operation]>) {
        let id = || Some(self.absent.clone().into());
        let data = || Some(b"kmipkit-probe".to_vec().into());
        let bytes = || Some(vec![0; 16]);
        let sha_256 = CryptographicParameters::default()
            .with(|made| made.hashing_algorithm = Some(HashingAlgorithm::Sha256.into()));
        let get = GetRequest::default().with(|made| {
            made.unique_identifier = id();
            made.key_format_type = Some(KeyFormatType::Raw.into());
        });
        let get_attributes = GetAttributesRequest::default().with(|made| {
            made.unique_identifier = id();
            made.attribute_references = vec![AttributeReference::Standard(Tag::State.into())];
        });
        let list = GetAttributeListRequest::default().with(|made| made.unique_identifier = id());
        let check = CheckRequest::default().with(|made| {
            made.unique_identifier = id();
            made.cryptographic_usage_mask = Some(CryptographicUsageMask::ENCRYPT);
        });
        let lease = ObtainLeaseRequest::default().with(|made| made.unique_identifier = id());
        let encrypt = EncryptRequest::default().with(|made| {
            made.unique_identifier = id();
            made.data = data();
        });
        let decrypt = DecryptRequest::default().with(|made| {
            made.unique_identifier = id();
            made.data = data();
            made.iv_counter_nonce = bytes();
        });
        let sign = SignRequest::default().with(|made| {
            made.unique_identifier = id();
            made.data = data();
        });
        let verify = SignatureVerifyRequest::default().with(|made| {
            made.unique_identifier = id();
            made.data = data();
            made.signature_data = bytes();
        });
        let mac = MacRequest::default().with(|made| {
            made.unique_identifier = id();
            made.cryptographic_parameters = Some(sha_256.clone());
            made.data = data();
        });
        let mac_verify = MacVerifyRequest::default().with(|made| {
            made.unique_identifier = id();
            made.cryptographic_parameters = Some(sha_256.clone());
            made.data = data();
            made.mac_data = bytes();
        });
        let validate = ValidateRequest::default()
            .with(|made| made.unique_identifiers = id().into_iter().collect());
        let hash = HashRequest::new(sha_256).with(|made| made.data = data());
        self.one(claimed, Operation::Get, &get, true);
        match self.get_absent.take() {
            Some((number, answer)) => {
                self.judge(claimed, Operation::GetAttributes, number, &answer, true);
            }
            None => self.one(claimed, Operation::GetAttributes, &get_attributes, true),
        }
        self.one(claimed, Operation::GetAttributeList, &list, true);
        self.one(claimed, Operation::Check, &check, true);
        self.one(claimed, Operation::ObtainLease, &lease, true);
        self.one(claimed, Operation::Encrypt, &encrypt, true);
        self.one(claimed, Operation::Decrypt, &decrypt, true);
        self.one(claimed, Operation::Sign, &sign, true);
        self.one(claimed, Operation::SignatureVerify, &verify, true);
        self.one(claimed, Operation::Mac, &mac, true);
        self.one(claimed, Operation::MacVerify, &mac_verify, true);
        // It may answer that a certificate it does not find is not valid.
        self.one(claimed, Operation::Validate, &validate, false);
        self.one(claimed, Operation::Hash, &hash, false);
        let random = RngRetrieveRequest::new(16);
        self.one(claimed, Operation::RngRetrieve, &random, false);
        self.one(claimed, Operation::Ping, &PingRequest::default(), false);
        let constraints = GetConstraintsRequest::default();
        self.one(claimed, Operation::GetConstraints, &constraints, false);
    }

    /// One of them; `of_absent`, whether it names the object that does not
    /// exist.
    fn one<O: kmipkit::protocol::operations::Operation<Response: 'static>>(
        &mut self,
        claimed: Option<&[Operation]>,
        operation: Operation,
        request: &O,
        of_absent: bool,
    ) {
        if !operation.is_defined_in(self.version) || self.session.interrupted() {
            return;
        }
        let what = if of_absent {
            format!("{} (an object that does not exist)", operation.name())
        } else {
            operation.name().to_string()
        };
        let (number, result) = self.send(&what, request);
        let answer = match &result {
            Ok(_) => Answer::Done,
            Err(error) => answer_of(error),
        };
        self.judge(claimed, operation, number, &answer, of_absent);
    }

    /// What the answer to request `number`, of `operation`, says of it.
    fn judge(
        &mut self,
        claimed: Option<&[Operation]>,
        operation: Operation,
        number: usize,
        answer: &Answer,
        of_absent: bool,
    ) {
        let claimed = claimed.map(|claimed| claimed.contains(&operation));
        let (verdict, text) = judged(answer, claimed, of_absent);
        self.push(operation.name(), verdict, &text, vec![number]);
    }
}

/// Whether the server says it does not have the operation.
fn unsupported(answer: &Answer) -> bool {
    matches!(answer, Answer::Refused { reason, .. }
        if *reason == reason_name(ResultReason::OperationNotSupported))
}

/// What the answer to an operation says of it: `claimed`, whether *Query*
/// lists it, if it lists any; `of_absent`, whether it named an object that
/// does not exist.
fn judged(answer: &Answer, claimed: Option<bool>, of_absent: bool) -> (Verdict, String) {
    let said = answer.describe();
    if unsupported(answer) {
        return match claimed {
            Some(true) => (
                Verdict::Deviates,
                format!("Query lists it, and it is {said}"),
            ),
            _ => (Verdict::NotSupported, said),
        };
    }
    match answer {
        Answer::Unreadable(_) => (Verdict::Deviates, said),
        Answer::Done if of_absent => (
            Verdict::Deviates,
            "done, on an object that does not exist".into(),
        ),
        // Only an answer about what was asked shows that it is there: a
        // server may refuse an operation it does not have in another way.
        Answer::Done if claimed == Some(false) => {
            (Verdict::Deviates, "Query does not list it: done".into())
        }
        answer if answer.says_gone() && claimed == Some(false) => {
            (Verdict::Deviates, format!("Query does not list it: {said}"))
        }
        Answer::Done => (Verdict::AsStandard, said),
        answer if answer.says_gone() => (Verdict::AsStandard, format!("it is there: {said}")),
        _ => (
            Verdict::Unclear,
            match claimed {
                Some(true) => format!("Query lists it: {said}"),
                Some(false) => format!("Query does not list it: {said}"),
                None => said,
            },
        ),
    }
}

/// What the answer to `function` says, and whether it has what KMIP
/// requires of it (KMIP 2.1 6.1.40).
fn answered(function: QueryFunction, answer: &QueryResponse) -> (Verdict, String) {
    let names = |names: Vec<String>| listed(names);
    let missing = |what: &str| (Verdict::Deviates, format!("the answer has no {what}"));
    let text = match function {
        QueryFunction::QueryOperations => {
            if answer.operations.is_empty() {
                return missing("Operation");
            }
            let items = answer.operations.iter().map(ToString::to_string);
            format!("{} operations: {}", items.len(), listed(items))
        }
        QueryFunction::QueryObjects => {
            if answer.object_types.is_empty() {
                return missing("Object Type");
            }
            names(
                answer
                    .object_types
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            )
        }
        QueryFunction::QueryServerInformation => {
            let mut said: Vec<String> = Vec::new();
            if let Some(vendor) = &answer.vendor_identification {
                said.push(format!("Vendor Identification {vendor:?}"));
            }
            if let Some(information) = &answer.server_information {
                said.extend(told(information));
            }
            let mut lacks = Vec::new();
            if answer.vendor_identification.is_none() {
                lacks.push("Vendor Identification");
            }
            if answer.server_information.is_none() {
                lacks.push("Server Information");
            }
            if !lacks.is_empty() {
                let (verdict, mut text) = missing(&lacks.join(" and no "));
                if !said.is_empty() {
                    let _ = write!(text, "; it says {}", names(said));
                }
                return (verdict, text);
            }
            names(said)
        }
        QueryFunction::QueryApplicationNamespaces => names(answer.application_namespaces.clone()),
        QueryFunction::QueryExtensionList | QueryFunction::QueryExtensionMap => {
            let extensions = &answer.extension_information;
            if function == QueryFunction::QueryExtensionMap
                && let Some(bare) = extensions
                    .iter()
                    .find(|e| e.extension_tag.is_none() || e.extension_type.is_none())
            {
                return (
                    Verdict::Deviates,
                    format!(
                        "{:?} has no Extension Tag or no Extension Type",
                        bare.extension_name
                    ),
                );
            }
            names(
                extensions
                    .iter()
                    .map(|e| e.extension_name.clone())
                    .collect(),
            )
        }
        QueryFunction::QueryAttestationTypes => names(
            answer
                .attestation_types
                .iter()
                .map(ToString::to_string)
                .collect(),
        ),
        QueryFunction::QueryRNGs => {
            if answer.rng_parameters.is_empty() {
                return missing("RNG Parameters");
            }
            let rngs = answer.rng_parameters.iter();
            names(rngs.map(|rng| rng.rng_algorithm.to_string()).collect())
        }
        QueryFunction::QueryValidations => {
            let validations = answer.validation_information.iter();
            names(
                validations
                    .map(|v| {
                        format!(
                            "{} {} level {}",
                            v.validation_authority_type, v.validation_type, v.validation_level
                        )
                    })
                    .collect(),
            )
        }
        QueryFunction::QueryProfiles => {
            let profiles = answer.profile_information.iter();
            names(profiles.map(|p| p.profile_name.to_string()).collect())
        }
        QueryFunction::QueryCapabilities => {
            let mut said = Vec::new();
            for c in &answer.capability_information {
                for (name, has) in [
                    ("Streaming", c.streaming_capability),
                    ("Asynchronous", c.asynchronous_capability),
                    ("Attestation", c.attestation_capability),
                    ("Batch Undo", c.batch_undo_capability),
                    ("Batch Continue", c.batch_continue_capability),
                    ("Quantum Safe", c.quantum_safe_capability),
                ] {
                    if let Some(has) = has {
                        said.push(format!("{name} {}", if has { "yes" } else { "no" }));
                    }
                }
            }
            names(said)
        }
        QueryFunction::QueryClientRegistrationMethods => names(
            answer
                .client_registration_methods
                .iter()
                .map(ToString::to_string)
                .collect(),
        ),
        QueryFunction::QueryDefaultsInformation => {
            let defaults = answer.defaults_information.as_ref();
            names(
                defaults
                    .into_iter()
                    .flat_map(|d| &d.object_defaults)
                    .filter_map(|d| Some(d.object_type.as_ref()?.to_string()))
                    .collect(),
            )
        }
        QueryFunction::QueryStorageProtectionMasks => {
            let masks = answer.protection_storage_masks.iter().flatten();
            names(
                masks
                    .flat_map(|mask| {
                        let flags = ProtectionStorageMask::FLAGS.iter();
                        flags.filter(|flag| mask.contains(flag.item))
                    })
                    .map(|flag| flag.name.to_string())
                    .collect(),
            )
        }
        QueryFunction::QueryCredentialInformation => {
            let information = answer.credential_information.as_ref();
            names(
                information
                    .into_iter()
                    .flat_map(|i| &i.credential_types)
                    .map(ToString::to_string)
                    .collect(),
            )
        }
        // One of a later KMIP, that this does not know how to say.
        _ => "answered".into(),
    };
    (Verdict::AsStandard, text)
}

/// What *Server Information* says that does not change from one answer to
/// the next (its load does), nor names one machine (its serial number, its
/// cluster).
fn told(information: &ServerInformation) -> Vec<String> {
    [
        ("Server Name", &information.server_name),
        ("Server Version", &information.server_version),
        ("Product Name", &information.product_name),
        ("Build Level", &information.build_level),
        ("Build Date", &information.build_date),
    ]
    .into_iter()
    .filter_map(|(name, said)| Some(format!("{name} {:?}", said.as_ref()?)))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(reason: ResultReason) -> Answer {
        Answer::Refused {
            reason: reason_name(reason),
            message: String::new(),
        }
    }

    /// What *Query* lists, against what is there.
    #[test]
    fn an_operation_is_as_query_says() {
        let absent = refused(ResultReason::OperationNotSupported);
        let there = refused(ResultReason::ItemNotFound);
        let denied = refused(ResultReason::PermissionDenied);
        for (answer, claimed, expected) in [
            (&there, Some(true), Verdict::AsStandard),
            (&there, Some(false), Verdict::Deviates),
            (&there, None, Verdict::AsStandard),
            (&absent, Some(true), Verdict::Deviates),
            (&absent, Some(false), Verdict::NotSupported),
            (&absent, None, Verdict::NotSupported),
            (&denied, Some(true), Verdict::Unclear),
            (&denied, Some(false), Verdict::Unclear),
            (&Answer::Done, Some(true), Verdict::Deviates),
            (
                &Answer::Unreadable("?".into()),
                Some(true),
                Verdict::Deviates,
            ),
        ] {
            assert_eq!(
                judged(answer, claimed, true).0,
                expected,
                "{answer:?} {claimed:?}"
            );
        }
        // Without an object, done is what it should be.
        assert_eq!(
            judged(&Answer::Done, Some(true), false).0,
            Verdict::AsStandard
        );
        assert_eq!(
            judged(&Answer::Done, Some(false), false).0,
            Verdict::Deviates
        );
    }

    /// What KMIP requires in an answer to *Query*, and what may be empty.
    #[test]
    fn an_answer_without_what_kmip_requires() {
        let empty = QueryResponse::default();
        for entry in QueryFunction::ENTRIES {
            let required = matches!(
                entry.item,
                QueryFunction::QueryOperations
                    | QueryFunction::QueryObjects
                    | QueryFunction::QueryServerInformation
                    | QueryFunction::QueryRNGs
            );
            let (verdict, text) = answered(entry.item, &empty);
            assert_eq!(verdict == Verdict::Deviates, required, "{text}");
        }
    }
}
