//! What each KMIP version defines of its own.
//!
//! Every other check runs in each version too, in the forms of that version
//! (a *Name* is a structure in 2.x and a Text String in 3.0; the library
//! writes the one that is due). Here is what those do not say:
//!
//! - **every version**: that what the server says in a version is of that
//!   version, and the two things KMIP does with other means since 3.0, the
//!   links and the groups;
//! - **since 2.1**: the requests a client leaves pending, the defaults read
//!   back and what a rotation does to the key it replaces. The other
//!   additions of 2.1 (*Ping*, *Set Constraints*, the *Rotate* attributes)
//!   are with their operation or attribute;
//! - **3.0**: the seven operations it adds, users, groups and credentials,
//!   its attributes, references by name and key encapsulation.
//!
//! In a version that does not have a thing the check sends nothing, and its
//! outcome is *not in this version*.

use std::time::Duration;

use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, DeactivationReason, Name};
use kmipkit::protocol::objects::{
    Certificate, DeviceCredential, HashedPasswordCredential, KeyBlock, KeyMaterial, ManagedObject,
    OtpCredential, PasswordCredential,
};
use kmipkit::protocol::operations::{
    AsynchronousCorrelationValues, CreateKeyPairRequest, CreateResponse, DefaultsInformation,
    KeyPurpose, ObjectDefaults,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    AsynchronousIndicator, CertificateType, CredentialType, CryptographicAlgorithm,
    CryptographicUsageMask, DeactivationReasonCode, HashingAlgorithm, KemAlgorithm, KeyFormatType,
    LinkType, ObjectClass, ObjectType, Operation, OtpAlgorithm, QueryFunction, State, Tag,
    ValidityIndicator,
};
use kmipkit::{Error, Secret};

use super::algorithms::{Kind, ML_DSA_65, ML_KEM_768, server_signature};
use super::operations::{OF_THE_SERVER, expect_invalid, expect_link, keeping_defaults};
use crate::harness::{Area, Checked, Fail, Outcome, Session, ensure};
use crate::kit::{self, cipher_usage};
use crate::local;

const AREA: Area = Area::Version;
const SIGN: CryptographicUsageMask = CryptographicUsageMask::SIGN;
const VERIFY: CryptographicUsageMask = CryptographicUsageMask::VERIFY;

pub fn run(s: &mut Session) {
    every_version(s);
    since_2_1(s);
    retirement(s);
    credentials(s);
    users_and_groups(s);
    attributes(s);
    encapsulation(s);
}

/// Ends the check in a version before `first`, which does not have `what`.
pub(super) fn since(s: &Session, first: Version, what: &str) -> Checked {
    if s.version() < first {
        return Err(Fail(Outcome::NotInVersion(format!(
            "{what} does not exist in KMIP {}",
            s.version()
        ))));
    }
    Ok(())
}

// --- Every version ---------------------------------------------------------------------

fn every_version(s: &mut Session) {
    // [versions/query-operations-only-operations]
    // The server says only operations that exist in the version of KMIP of the request.
    // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Query"/>
    //   <RequestPayload>
    //     <QueryFunction type="Enumeration" value="QueryOperations"/>
    //   </RequestPayload>
    s.check(
        AREA,
        "Query Operations: only operations of the version",
        "the answer in this version",
        "Query (Query Operations)",
        |s| {
            let answer = s.go("Query", |c| c.query([QueryFunction::QueryOperations]))?;
            let since_2_1 = [
                Operation::Ping,
                Operation::Process,
                Operation::QueryAsynchronousRequests,
                Operation::SetConstraints,
                Operation::GetConstraints,
                Operation::SetDefaults,
            ];
            let since_3_0 = [
                Operation::CreateCredential,
                Operation::CreateGroup,
                Operation::CreateUser,
                Operation::Deactivate,
                Operation::Decapsulate,
                Operation::Encapsulate,
                Operation::Obliterate,
            ];
            let mut later = Vec::new();
            if s.version() < Version::V2_1 {
                later.extend(since_2_1);
            }
            if s.version() < Version::V3_0 {
                later.extend(since_3_0);
            }
            let wrong: Vec<String> = answer
                .operations
                .iter()
                .filter(|listed| later.iter().any(|later| **listed == *later))
                .map(ToString::to_string)
                .collect();
            s.note(format!("{} operations listed", answer.operations.len()));
            ensure(!answer.operations.is_empty(), || "no operations".into())?;
            ensure(wrong.is_empty(), || {
                format!(
                    "lists operations KMIP {} does not have: {}",
                    s.version(),
                    wrong.join(", ")
                )
            })
        },
    );

    // [versions/query-objects-only-object-types]
    // The server says only types of object that exist in the version of KMIP of the request.
    // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Query"/>
    //   <RequestPayload>
    //     <QueryFunction type="Enumeration" value="QueryObjects"/>
    //   </RequestPayload>
    s.check(
        AREA,
        "Query Objects: only object types of the version",
        "the answer in this version",
        "Query (Query Objects)",
        |s| {
            let answer = s.go("Query", |c| c.query([QueryFunction::QueryObjects]))?;
            let since_3_0 = [
                ObjectType::User,
                ObjectType::Group,
                ObjectType::PasswordCredential,
                ObjectType::DeviceCredential,
                ObjectType::OneTimePasswordCredential,
                ObjectType::HashedPasswordCredential,
            ];
            let before = s.version() < Version::V3_0;
            let wrong: Vec<String> = answer
                .object_types
                .iter()
                .filter(|listed| before && since_3_0.iter().any(|later| **listed == *later))
                .map(ToString::to_string)
                .collect();
            s.note(format!("{} object types listed", answer.object_types.len()));
            ensure(!answer.object_types.is_empty(), || "no object types".into())?;
            ensure(wrong.is_empty(), || {
                format!(
                    "lists object types KMIP {} does not have: {}",
                    s.version(),
                    wrong.join(", ")
                )
            })
        },
    );

    // The standard way, the library refuses an answer with an attribute the
    // version does not have, or has otherwise; the flexible way, it keeps
    // those apart and the check says which they are.
    // [versions/get-attributes-every-attribute-as]
    // Every attribute that the server gives of a key exists in the version of KMIP of the request,
    // and has the type that KMIP says.
    // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        AREA,
        "Get Attributes: every attribute as the version defines it",
        "all those of a symmetric key",
        "Create (AES-256); Get Attributes with no Attribute Reference",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let answer = s.go("Get Attributes", |c| c.get_attributes(&id))?;
            if !answer.unread_attributes.is_empty() {
                let unread: Vec<String> = answer
                    .unread_attributes
                    .iter()
                    .map(|attribute| attribute.tag.to_string())
                    .collect();
                s.note(format!("could not be read: {}", unread.join(", ")));
            }
            s.note(format!("{} attributes read", answer.attributes.len()));
            ensure(!answer.attributes.is_empty(), || {
                "Get Attributes returns no attribute".into()
            })
        },
    );

    // [versions/links-link-2-0-2-1-an-attribute]
    // Each key of a pair says which is the other: with a Link in KMIP 2.x, and in 3.0 with an
    // attribute for each type of link.
    // KMIP: Link (4.31 in 2.0 and 2.1); Private Key Link (4.35.15 in 3.0); Public Key Link (4.35.16
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="Link"/>
    //   </RequestPayload>
    s.check(
        AREA,
        "Links: Link (2.0, 2.1), an attribute for each type (3.0)",
        "between the keys of a pair",
        "Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other)",
        |s| {
            let (private, public) = kit::create_key_pair(
                s,
                CryptographicAlgorithm::Rsa,
                Some(2048),
                None,
                SIGN,
                VERIFY,
            )?;
            expect_link(s, &private, LinkType::PublicKeyLink, &public)?;
            expect_link(s, &public, LinkType::PrivateKeyLink, &private)
        },
    );

    // [versions/groups-object-group-2-0-2-1-group-link-3]
    // Locate finds the two keys of a group and not the third: by an Object Group in KMIP 2.x, and
    // in 3.0 by a Group Link to a group that exists.
    // KMIP: Object Group (4.35 in 2.0 and 2.1); Group Link (4.35.7 in 3.0); Locate (6.1.27 in 2.0,
    // 6.1.28 in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <ObjectGroup type="TextString" value="$NAME_0"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA,
        "Groups: Object Group (2.0, 2.1), Group Link (3.0)",
        "Locate finds the objects of a group",
        "Create two keys in a group and another outside (in 3.0, Create Group first); Locate (the group)",
        |s| {
            let group = if s.version() >= Version::V3_0 {
                Attribute::GroupLink(Identifier::Reference(create_group(s)?.to_string()))
            } else {
                Attribute::ObjectGroup(s.name())
            };
            let mut members = Vec::new();
            for _ in 0..2 {
                members.push(create_with(s, group.clone())?.to_string());
            }
            let outside = kit::create_aes(s, 256, cipher_usage())?.to_string();
            let found: Vec<String> = s
                .go("Locate", |c| c.locate().attribute(group.clone()))?
                .unique_identifiers
                .iter()
                .map(ToString::to_string)
                .collect();
            ensure(
                found.len() == 2
                    && members.iter().all(|member| found.contains(member))
                    && !found.contains(&outside),
                || format!("Locate (the group) found {} objects, not the 2 in it", found.len()),
            )
        },
    );

    // [versions/unique-identifier-a-name-reference-3-0]
    // In KMIP 3.0 an object can be asked for by its Name in the place of its identifier: Get gives
    // that object.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="NameReference" value="$NAME_0"/>
    //   </RequestPayload>
    s.check(
        AREA,
        "Unique Identifier: a Name Reference (3.0)",
        "Get of an object by its Name",
        "Create (AES-256, Name); Get (Unique Identifier: a Name Reference)",
        |s| {
            since(s, Version::V3_0, "Name Reference")?;
            let name = s.name();
            let created = s.go("Create", |c| {
                c.create_aes_key(256, KeyPurpose::Encrypt)
                    .unwrap()
                    .name(&name)
            })?;
            let id = created.unique_identifier;
            s.track(&id);
            let got = s.go("Get", |c| c.get(Identifier::Name(name.clone())))?;
            ensure(got.unique_identifier.to_string() == id.to_string(), || {
                format!(
                    "Get returned {} for the Name of {id}",
                    got.unique_identifier
                )
            })
        },
    );
}

/// *Create*: an AES key with one more attribute.
fn create_with(s: &mut Session, attribute: Attribute) -> Checked<Identifier> {
    let created = s.go("Create", |c| {
        c.create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .attribute(attribute)
    })?;
    s.track(&created.unique_identifier);
    Ok(created.unique_identifier)
}

// --- Since KMIP 2.1 --------------------------------------------------------------------

/// *Create* with the *Asynchronous Indicator* Mandatory: the name of the key
/// and the *Asynchronous Correlation Value* of the pending request.
fn pending_create(s: &mut Session) -> Checked<(String, Vec<u8>)> {
    let name = s.name();
    let answer = s
        .client()?
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name(&name)
        .asynchronous(AsynchronousIndicator::Mandatory)
        .send();
    match answer {
        Err(Error::Pending(correlation)) => Ok((name, correlation)),
        Err(error) => Err(Session::fail("Create (asynchronous)", error)),
        Ok(created) => {
            s.track(&created.unique_identifier);
            Err(Fail::wrong(
                "the server performed the request synchronously, with no Asynchronous Correlation Value",
            ))
        }
    }
}

/// Waits for a pending *Create* with *Poll* and tracks its key, found by its
/// name, whatever *Poll* says. The last answer must be that of the *Create*
/// (KMIP 2.1 §6.1.38), with the same key. Returns how many times *Poll* said it was
/// still pending.
pub(super) fn finish(s: &mut Session, name: &str, correlation: &[u8]) -> Checked<u32> {
    let version = s.version();
    let mut pending = 0;
    let mut unfinished = false;
    let polled = loop {
        let answer = match s.client() {
            Ok(client) => client.poll(correlation).send(),
            Err(fail) => break Err(fail),
        };
        match s.keep(answer) {
            Ok(answer) => {
                break answer.payload::<CreateResponse>(version).map_err(|error| {
                    Fail(Outcome::Library {
                        step: "Poll".into(),
                        error: format!("the response is not that of the Create: {error}"),
                    })
                });
            }
            Err(Error::Pending(_)) if pending < 20 => {
                pending += 1;
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(error) => {
                unfinished = matches!(error, Error::Pending(_));
                break Err(Session::fail("Poll", error));
            }
        }
    };
    let found = s.go("Locate", |c| c.locate().name(name));
    if unfinished || found.is_err() {
        // The key may be there, or be made later: it is reported as left
        // behind, by its name.
        s.leave(name);
    }
    let own = match &found {
        Ok(found) => kit::track_named(s, &found.unique_identifiers, name),
        Err(_) => Vec::new(),
    };
    let created = polled?;
    let found = found?;
    ensure(found.unique_identifiers.len() == 1, || {
        format!(
            "Poll ended, and Locate finds {} keys with the Name",
            found.unique_identifiers.len()
        )
    })?;
    ensure(
        created.object_type == ObjectType::SymmetricKey
            && created.unique_identifier == found.unique_identifiers[0],
        || {
            format!(
                "Poll answers with the {} {}, and the key created is {}",
                created.object_type, created.unique_identifier, found.unique_identifiers[0]
            )
        },
    )?;
    ensure(own.contains(&created.unique_identifier), || {
        "Get Attributes does not give the key that Poll answers with the Name it was created with"
            .into()
    })?;
    Ok(pending)
}

fn since_2_1(s: &mut Session) {
    // [operations/query-asynchronous-requests/a-pending-create-is-listed]
    // A Create that the server left for later is in its list, by the value it gave, and Poll gives
    // its answer.
    // KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0); Poll (6.1.36 in 2.0, 6.1.38
    // in 2.1, 6.1.45 in 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_0"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        Area::Operation,
        "Query Asynchronous Requests",
        "a pending Create is listed",
        "Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its Asynchronous Correlation Value); Poll, whose answer must be that of the Create",
        |s| {
            since(s, Version::V2_1, "Query Asynchronous Requests")?;
            let (name, correlation) = pending_create(s)?;
            let wanted = AsynchronousCorrelationValues {
                values: vec![correlation.clone()],
            };
            let listed = s.go("Query Asynchronous Requests", |c| {
                c.query_asynchronous_requests()
                    .with(|request| request.asynchronous_correlation_values = Some(wanted))
            });
            finish(s, &name, &correlation)?;
            let listed = listed?;
            let found = listed.asynchronous_requests.iter().find(|request| {
                request.asynchronous_correlation_value == correlation
            });
            ensure(
                found.is_some_and(|request| request.operation == Operation::Create),
                || {
                    format!(
                        "{} requests are listed, none of them the pending Create",
                        listed.asynchronous_requests.len()
                    )
                },
            )
        },
    );
    // [operations/process/a-pending-create]
    // A Create that the server left for later is done when Process asks for it: Poll gives its
    // answer at once.
    // KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in
    // 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_0"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        Area::Operation,
        "Process",
        "a pending Create",
        "Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be that of the Create, and not Operation Pending",
        |s| {
            since(s, Version::V2_1, "Process")?;
            let (name, correlation) = pending_create(s)?;
            let processed = s.go("Process", |c| c.process(correlation.clone()));
            let pending = finish(s, &name, &correlation)?;
            processed?;
            ensure(pending == 0, || {
                "Poll answers Operation Pending after Process".into()
            })
        },
    );

    // [operations/set-defaults/query-defaults-information-returns]
    // Query says the default that was set, and after the check those of before. Only with
    // --server-settings: it changes what every client gets.
    // KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Query (6.1.37 in 2.0, 6.1.40 in 2.1,
    // 6.1.47 in 3.0); Defaults Information (7.7 in 2.0, 7.11 in 2.1, 7.12 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SetDefaults"/>
    //   <RequestPayload>
    //     <DefaultsInformation>
    //       <ObjectDefaults>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicLength type="Integer" value="256"/>
    //         </Attributes>
    //       </ObjectDefaults>
    //     </DefaultsInformation>
    //   </RequestPayload>
    s.check_if(
        Area::Operation,
        "Set Defaults",
        "Query Defaults Information returns them",
        "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (those of before, or none); Query (Query Defaults Information)",
        OF_THE_SERVER,
        |s| {
            let defaults = DefaultsInformation {
                object_defaults: vec![ObjectDefaults {
                    object_type: Some(ObjectType::SymmetricKey.into()),
                    object_types: None,
                    attributes: vec![Attribute::CryptographicLength(256)],
                    object_groups: None,
                }],
            };
            let answer = keeping_defaults(s, |s| {
                s.go("Set Defaults", |c| c.set_defaults(Some(defaults)))?;
                s.go("Query", |c| {
                    c.query([QueryFunction::QueryDefaultsInformation])
                })
            })?;
            let found = answer.defaults_information.is_some_and(|information| {
                information.object_defaults.iter().any(|defaults| {
                    let of = defaults.object_types.iter().flat_map(|of| &of.object_types);
                    defaults
                        .object_type
                        .iter()
                        .chain(of)
                        .any(|of| *of == ObjectType::SymmetricKey)
                        && defaults
                            .attributes
                            .contains(&Attribute::CryptographicLength(256))
                })
            });
            ensure(found, || {
                "Query Defaults Information does not return the default that was set".into()
            })
        },
    );

    // [attributes/rotate-latest]
    // After a Re-key, Rotate Latest is true on the new key and not on the one it takes the place
    // of.
    // KMIP: Rotate Latest (4.52 in 2.1, 4.58 in 3.0); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="RotateLatest"/>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "Rotate Latest",
        "not true on the key that was replaced",
        "Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key",
        |s| {
            since(s, Version::V2_1, "Rotate Latest")?;
            let id = kit::active_aes(s, 256, cipher_usage())?;
            let replacement = kit::re_key(s, &id, |_| ())?;
            let found = kit::attribute(s, &id, Tag::RotateLatest)?;
            s.note(match &found {
                Some(_) => "the replaced key has the attribute",
                None => "the replaced key has no Rotate Latest",
            });
            ensure(found != Some(Attribute::RotateLatest(true)), || {
                "Rotate Latest is true on a key that has a replacement".into()
            })?;
            // A server without the attribute does not say which is the latest.
            let latest = kit::attribute(s, &replacement, Tag::RotateLatest)?;
            ensure(latest == Some(Attribute::RotateLatest(true)), || {
                "Rotate Latest is not true on the replacement either".into()
            })
        },
    );
}

// --- KMIP 3.0: Deactivate, Obliterate ----------------------------------------------------

fn retirement(s: &mut Session) {
    // [operations/query/query-credential-information]
    // The server says which credentials it takes.
    // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Credential Information (7.9 in
    // 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="Query"/>
    //   <RequestPayload>
    //     <QueryFunction type="Enumeration" value="QueryCredentialInformation"/>
    //   </RequestPayload>
    s.check(
        Area::Operation,
        "Query",
        "Query Credential Information",
        "Query with Query Credential Information",
        |s| {
            since(s, Version::V3_0, "Query Credential Information")?;
            s.go("Query", |c| {
                c.query([QueryFunction::QueryCredentialInformation])
            })
            .map(|_| ())
        },
    );
    // [operations/deactivate/an-active-key]
    // An Active key is Deactivated after it, with no reason given.
    // KMIP: Deactivate (6.1.14 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="Deactivate"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        Area::Operation,
        "Deactivate",
        "an Active key",
        "Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State)",
        |s| {
            since(s, Version::V3_0, "Deactivate")?;
            let id = kit::active_aes(s, 256, cipher_usage())?;
            s.go("Deactivate", |c| c.deactivate(&id))?;
            kit::expect_state(s, &id, State::Deactivated)
        },
    );
    // [attributes/deactivation-reason]
    // The key keeps the reason that the Deactivate gave.
    // KMIP: Deactivation Reason (4.21 in 3.0); Deactivate (6.1.14 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="Deactivate"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <DeactivationReason>
    //       <DeactivationReasonCode type="Enumeration" value="UsageLimit"/>
    //       <DeactivationMessage type="TextString" value="kmipkit interoperability test"/>
    //     </DeactivationReason>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "Deactivation Reason",
        "set by the server: the one Deactivate gave",
        "Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes (Deactivation Reason)",
        |s| {
            since(s, Version::V3_0, "Deactivation Reason")?;
            let id = kit::active_aes(s, 256, cipher_usage())?;
            let reason = DeactivationReason {
                code: DeactivationReasonCode::UsageLimit.into(),
                message: Some("kmipkit interoperability test".into()),
            };
            s.go("Deactivate", |c| {
                c.deactivate(&id)
                    .with(|request| request.deactivation_reason = Some(reason))
            })?;
            let found = kit::attribute(s, &id, Tag::DeactivationReason)?;
            ensure(
                matches!(&found, Some(Attribute::DeactivationReason(reason))
                    if reason.code == DeactivationReasonCode::UsageLimit),
                || "Get Attributes does not return the Deactivation Reason that was given".into(),
            )
        },
    );
    // [operations/obliterate/a-pre-active-key]
    // After it nothing is left of the key: Get Attributes does not find it, as it finds the record
    // of one that was destroyed.
    // KMIP: Obliterate (6.1.41 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="Obliterate"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        Area::Operation,
        "Obliterate",
        "a Pre-Active key",
        "Create; Obliterate; Get Attributes (State), which must not find the object",
        |s| {
            since(s, Version::V3_0, "Obliterate")?;
            let id = kit::create_aes(s, 256, cipher_usage())?;
            s.go("Obliterate", |c| c.obliterate(&id))?;
            match kit::attribute(s, &id, Tag::State) {
                Err(Fail(Outcome::Refused { reason, .. })) => {
                    s.note(format!("Get Attributes after Obliterate: {reason}"));
                    ensure(
                        reason == "Object Not Found" || reason == "Item Not Found",
                        || {
                            format!(
                                "the object is refused with {reason}, not as one that is not there"
                            )
                        },
                    )
                }
                Err(other) => Err(other),
                Ok(_) => Err(Fail::wrong(
                    "Get Attributes still answers for the object after Obliterate",
                )),
            }
        },
    );
}

// --- KMIP 3.0: credentials, users, groups --------------------------------------------------

/// *Create Credential*: a password nobody else has, of no use after the
/// check.
fn create_password(s: &mut Session) -> Checked<Identifier> {
    let password = s.name();
    create_credential(
        s,
        CredentialType::Password,
        ManagedObject::PasswordCredential(PasswordCredential {
            password: Some(Secret::new(password)),
            password_salt: None,
            password_salt_algorithm: None,
            salted_password: None,
            iteration_count: None,
        }),
    )
}

fn create_credential(
    s: &mut Session,
    credential_type: CredentialType,
    credential: ManagedObject,
) -> Checked<Identifier> {
    let created = s.go("Create Credential", |c| {
        c.create_credential(credential_type, credential)
    })?;
    s.track_system(&created.unique_identifier);
    Ok(created.unique_identifier)
}

/// *Create Group*, with a name.
fn create_group(s: &mut Session) -> Checked<Identifier> {
    let name = s.name();
    let created = s.go("Create Group", |c| c.create_group().name(name))?;
    s.track_system(&created.unique_identifier);
    Ok(created.unique_identifier)
}

/// *Create User*, with a name and this credential.
fn create_user(s: &mut Session, credential: &Identifier) -> Checked<Identifier> {
    let name = s.name();
    let link = Attribute::CredentialLink(Identifier::Reference(credential.to_string()));
    let created = s.go("Create User", |c| {
        c.create_user().name(name).attribute(link)
    })?;
    s.track_system(&created.unique_identifier);
    Ok(created.unique_identifier)
}

/// Fails unless the *Object Type* of `id` is `expected`.
fn expect_type(s: &mut Session, id: &Identifier, expected: ObjectType) -> Checked {
    let found = kit::attribute(s, id, Tag::ObjectType)?;
    ensure(
        matches!(&found, Some(Attribute::ObjectType(found)) if *found == expected),
        || format!("the Object Type is not {}", Enumerated::Known(expected)),
    )
}

fn credentials(s: &mut Session) {
    const CREDENTIAL: &str = "Create Credential";
    let text = |value: &str| Some(value.to_string());
    let kinds: [(&str, &str, CredentialType, ObjectType, ManagedObject); 4] = [
        (
            "Password Credential",
            "a password",
            CredentialType::Password,
            ObjectType::PasswordCredential,
            ManagedObject::PasswordCredential(PasswordCredential {
                password: Some(Secret::new("kmipkit-interop-password".into())),
                password_salt: None,
                password_salt_algorithm: None,
                salted_password: None,
                iteration_count: None,
            }),
        ),
        (
            "Device Credential",
            "a device",
            CredentialType::Device,
            ObjectType::DeviceCredential,
            ManagedObject::DeviceCredential(DeviceCredential {
                device_serial_number: text("kmipkit-interop-serial"),
                device_identifier: text("kmipkit-interop-device"),
                network_identifier: text("kmipkit-interop-network"),
                machine_identifier: text("kmipkit-interop-machine"),
                media_identifier: text("kmipkit-interop-media"),
            }),
        ),
        (
            "One Time Password Credential",
            "a one time password (TOTP)",
            CredentialType::OneTimePassword,
            ObjectType::OneTimePasswordCredential,
            ManagedObject::OtpCredential(OtpCredential {
                otp_algorithm: OtpAlgorithm::Totp.into(),
                otp_digest: Some(CryptographicAlgorithm::HmacSha1.into()),
                otp_serial: text("kmipkit-interop-otp"),
                otp_seed: Some(Secret::new(kit::bytes(40, 20))),
                otp_interval: Some(30),
                otp_digits: Some(6),
            }),
        ),
        (
            "Hashed Password Credential",
            "a hashed password",
            CredentialType::HashedPassword,
            ObjectType::HashedPasswordCredential,
            ManagedObject::HashedPasswordCredential(HashedPasswordCredential {
                hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
                hashed_username_password: Secret::new(kit::bytes(41, 32)),
                hashed_password_username: Secret::new(kit::bytes(42, 32)),
            }),
        ),
    ];
    for (row, variant, credential_type, object_type, credential) in kinds {
        // [operations/create-credential/a-value]
        // The server makes the credential, which is an object of that type.
        // It makes 8 checks: Create Credential: a password | Password Credential: a password |
        // Create Credential: a device | Device Credential: a device | and more.
        // KMIP: Create Credential (6.1.9 in 3.0).
        // It sends, in KMIP 3.0, for Create Credential: a password (in the others change
        // CredentialType, DeviceCredential, DeviceIdentifier, DeviceSerialNumber,
        // HashedPasswordCredential and more):
        //   <Operation type="Enumeration" value="CreateCredential"/>
        //   <RequestPayload>
        //     <CredentialType type="Enumeration" value="Password"/>
        //     <Attributes/>
        //     <PasswordCredential>
        //       <Password type="TextString" value="kmipkit-interop-password"/>
        //     </PasswordCredential>
        //   </RequestPayload>
        s.check(
            Area::Operation,
            CREDENTIAL,
            variant,
            &format!("Create Credential ({row}); Get Attributes (Object Type)"),
            |s| {
                since(s, Version::V3_0, CREDENTIAL)?;
                let id = create_credential(s, credential_type, credential.clone())?;
                expect_type(s, &id, object_type)
            },
        );
        s.also(Area::ObjectType, row);
    }
    // [operations/create-credential/a-certificate]
    // The server makes a credential of a certificate, which is an object.
    // KMIP: Create Credential (6.1.9 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="CreateCredential"/>
    //   <RequestPayload>
    //     <CredentialType type="Enumeration" value="Certificate"/>
    //     <Attributes/>
    //     <Certificate>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <CertificateValue type="ByteString" value="(bytes)"/>
    //     </Certificate>
    //   </RequestPayload>
    s.check(
        Area::Operation,
        CREDENTIAL,
        "a certificate",
        "Create Credential (Certificate: X.509); Get Attributes (Object Type)",
        |s| {
            since(s, Version::V3_0, CREDENTIAL)?;
            let certificate = ManagedObject::Certificate(Certificate {
                certificate_type: CertificateType::X509.into(),
                certificate_value: local::ok(local::certificate(
                    local::rsa(),
                    "kmipkit-interop-user",
                ))?,
            });
            let id = create_credential(s, CredentialType::Certificate, certificate)?;
            expect_type(s, &id, ObjectType::Certificate)
        },
    );
}

fn users_and_groups(s: &mut Session) {
    // [operations/create-user/with-a-password]
    // The server makes a user with that credential, which is an object of the type User.
    // It makes 2 checks: Create User | User.
    // KMIP: Create User (6.1.13 in 3.0).
    // It sends, in KMIP 3.0, for Create User:
    //   <Operation type="Enumeration" value="CreateUser"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name type="TextString" value="$NAME_0"/>
    //       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        Area::Operation,
        "Create User",
        "with a password",
        "Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Object Type)",
        |s| {
            since(s, Version::V3_0, "Create User")?;
            let credential = create_password(s)?;
            let user = create_user(s, &credential)?;
            expect_type(s, &user, ObjectType::User)
        },
    );
    s.also(Area::ObjectType, "User");
    // [attributes/credential-link]
    // A user has the link to the credential it was made with.
    // KMIP: Create User (6.1.13 in 3.0); Credential Link (4.35.4 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="CreateUser"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name type="TextString" value="$NAME_0"/>
    //       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "Credential Link",
        "set by the client when a user is created",
        "Create Credential (Password Credential); Create User (Name, Credential Link); Get Attributes (Credential Link)",
        |s| {
            since(s, Version::V3_0, "Credential Link")?;
            let credential = create_password(s)?;
            let user = create_user(s, &credential)?;
            let found = kit::attribute(s, &user, Tag::CredentialLink)?;
            ensure(
                matches!(&found, Some(Attribute::CredentialLink(linked))
                    if linked.to_string() == credential.to_string()),
                || "Get Attributes does not return the link to the credential".into(),
            )
        },
    );
    // [operations/create-group/with-a-name]
    // The server makes a group, which is an object of the type Group.
    // It makes 2 checks: Create Group | Group.
    // KMIP: Create Group (6.1.10 in 3.0).
    // It sends, in KMIP 3.0, for Create Group:
    //   <Operation type="Enumeration" value="CreateGroup"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name type="TextString" value="$NAME_0"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        Area::Operation,
        "Create Group",
        "with a Name",
        "Create Group (Name); Get Attributes (Object Type)",
        |s| {
            since(s, Version::V3_0, "Create Group")?;
            let group = create_group(s)?;
            expect_type(s, &group, ObjectType::Group)
        },
    );
    s.also(Area::ObjectType, "Group");
    // [attributes/group-link]
    // A key has the link to the group it was made in.
    // KMIP: Group Link (4.35.7 in 3.0); Create Group (6.1.10 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <GroupLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "Group Link",
        "set by the client when a key is created",
        "Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link)",
        |s| {
            since(s, Version::V3_0, "Group Link")?;
            let group = create_group(s)?.to_string();
            let key = create_with(
                s,
                Attribute::GroupLink(Identifier::Reference(group.clone())),
            )?;
            let found = kit::attribute(s, &key, Tag::GroupLink)?;
            ensure(
                matches!(&found, Some(Attribute::GroupLink(linked)) if linked.to_string() == group),
                || "Get Attributes does not return the link to the group".into(),
            )
        },
    );
}

// --- KMIP 3.0: attributes --------------------------------------------------------------------

/// Fails unless the counter `tag` of `id` is `expected`.
fn expect_count(s: &mut Session, id: &Identifier, tag: Tag, expected: i64) -> Checked {
    let count = match kit::attribute(s, id, tag)? {
        Some(
            Attribute::CertifyCounter(count)
            | Attribute::DecryptCounter(count)
            | Attribute::EncryptCounter(count)
            | Attribute::SignCounter(count)
            | Attribute::SignatureVerifyCounter(count),
        ) => count,
        _ => {
            return Err(Fail::wrong(
                "Get Attributes does not return the attribute, which a key always has",
            ));
        }
    };
    ensure(count == expected, || {
        format!("the count is {count}, expected {expected}")
    })
}

fn attributes(s: &mut Session) {
    // [attributes/object-class]
    // A key made without an Object Class is of the class User.
    // KMIP: Object Class (4.40 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="ObjectClass"/>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "Object Class",
        "User, for a key created without it",
        "Create (AES-256); Get Attributes (Object Class)",
        |s| {
            since(s, Version::V3_0, "Object Class")?;
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let found = kit::attribute(s, &id, Tag::ObjectClass)?;
            ensure(
                matches!(&found, Some(Attribute::ObjectClass(class)) if *class == ObjectClass::User),
                || "the Object Class is not User".into(),
            )
        },
    );
    // [attributes/encrypt-counter]
    // The count is 0 for a new key, and goes up by one with each Encrypt.
    // KMIP: Encrypt Counter (4.13.3 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="EncryptCounter"/>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "Encrypt Counter",
        "goes up with each Encrypt",
        "Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get Attributes (Encrypt Counter) before and after each: 0, 1, 2",
        |s| {
            since(s, Version::V3_0, "Encrypt Counter")?;
            let id = kit::active_aes(s, 256, cipher_usage())?;
            expect_count(s, &id, Tag::EncryptCounter, 0)?;
            for (nonce, count) in [(46, 1), (47, 2)] {
                s.go("Encrypt", |c| {
                    c.encrypt(&id, kit::bytes(43, 16))
                        .parameters(gcm())
                        .iv(kit::bytes(nonce, 12))
                })?;
                expect_count(s, &id, Tag::EncryptCounter, count)?;
            }
            Ok(())
        },
    );
    // [attributes/decrypt-counter]
    // The count is 0 for a key that decrypted nothing.
    // KMIP: Decrypt Counter (4.13.2 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="DecryptCounter"/>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "Decrypt Counter",
        "0 for a key never used",
        "Create (AES-256); Get Attributes (Decrypt Counter)",
        |s| {
            since(s, Version::V3_0, "Decrypt Counter")?;
            let id = kit::create_aes(s, 256, cipher_usage())?;
            expect_count(s, &id, Tag::DecryptCounter, 0)
        },
    );
    // [attributes/sign-counter]
    // The count is 0 for a new key, and 1 after a Sign.
    // KMIP: Sign Counter (4.13.4 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="SignCounter"/>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "Sign Counter",
        "goes up with each Sign",
        "Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) before and after: 0, 1",
        |s| {
            since(s, Version::V3_0, "Sign Counter")?;
            let (private, _) = rsa_pair(s)?;
            expect_count(s, &private, Tag::SignCounter, 0)?;
            s.go("Sign", |c| {
                c.sign(&private, kit::bytes(44, 32)).parameters(pkcs1())
            })?;
            expect_count(s, &private, Tag::SignCounter, 1)
        },
    );
    // [attributes/signature-verify-counter]
    // The count is 0 for a new key, and 1 after a Signature Verify.
    // KMIP: Signature Verify Counter (4.13.5 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="SignatureVerifyCounter"/>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "Signature Verify Counter",
        "goes up with each Signature Verify",
        "Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get Attributes (Signature Verify Counter) before and after: 0, 1",
        |s| {
            since(s, Version::V3_0, "Signature Verify Counter")?;
            let (private, public) = rsa_pair(s)?;
            let data = kit::bytes(44, 32);
            let signature = s
                .go("Sign", |c| c.sign(&private, data.clone()).parameters(pkcs1()))?
                .signature_data
                .ok_or_else(|| Fail::wrong("no Signature Data"))?;
            expect_count(s, &public, Tag::SignatureVerifyCounter, 0)?;
            let verified = s.go("Signature Verify", |c| {
                c.signature_verify(&public, data, signature)
                    .parameters(pkcs1())
            })?;
            ensure(
                verified.validity_indicator == Some(ValidityIndicator::Valid.into()),
                || format!("the signature is {:?}", verified.validity_indicator),
            )?;
            expect_count(s, &public, Tag::SignatureVerifyCounter, 1)
        },
    );
    // [attributes/certify-counter]
    // The count is 0 for a key that certified nothing.
    // KMIP: Certify Counter (4.13.1 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="CertifyCounter"/>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "Certify Counter",
        "0 for a key never used",
        "Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key",
        |s| {
            since(s, Version::V3_0, "Certify Counter")?;
            // KMIP 3.0, 4.13.1: of a Public Key or a Certificate Request.
            let (_, public) = kit::create_key_pair(
                s,
                CryptographicAlgorithm::Rsa,
                Some(2048),
                None,
                SIGN,
                VERIFY,
            )?;
            expect_count(s, &public, Tag::CertifyCounter, 0)
        },
    );
    // [attributes/nist-security-category]
    // An ML-DSA-65 key says that it is of category 3, as it was made.
    // KMIP: NIST Security Category (4.39 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <Name type="TextString" value="$NAME_0"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <NISTSecurityCategory type="Integer" value="3"/>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <Name type="TextString" value="$NAME_1"/>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
    s.check(
        Area::Attribute,
        "NIST Security Category",
        "3, for ML-DSA-65",
        "Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes (NIST Security Category) of the private key",
        |s| {
            since(s, Version::V3_0, "NIST Security Category")?;
            // The client says it: KMIP 3.0, 4.39 lets a server that was not
            // told have none.
            let named = |name: String| Attribute::Name(Name::new(name));
            let request = CreateKeyPairRequest {
                common_attributes: Some(vec![Attribute::CryptographicAlgorithm(
                    CryptographicAlgorithm::MlDsa65.into(),
                )]),
                private_key_attributes: Some(vec![
                    named(s.name()),
                    Attribute::CryptographicUsageMask(SIGN),
                    Attribute::NistSecurityCategory(3),
                ]),
                public_key_attributes: Some(vec![
                    named(s.name()),
                    Attribute::CryptographicUsageMask(VERIFY),
                ]),
                ..CreateKeyPairRequest::default()
            };
            let pair = s.send("Create Key Pair", &request)?;
            s.track(&pair.public_key_unique_identifier);
            s.track(&pair.private_key_unique_identifier);
            let private = pair.private_key_unique_identifier;
            let found = kit::attribute(s, &private, Tag::NistSecurityCategory)?;
            ensure(found == Some(Attribute::NistSecurityCategory(3)), || {
                format!("Get Attributes returns {found:?}, not the category 3")
            })
        },
    );
}

fn gcm() -> CryptographicParameters {
    kit::mode(
        CryptographicAlgorithm::Aes,
        kmipkit::spec::BlockCipherMode::Gcm,
        None,
    )
}

fn pkcs1() -> CryptographicParameters {
    kit::padded(
        CryptographicAlgorithm::Rsa,
        Some(kmipkit::spec::PaddingMethod::Pkcs1V1_5),
        Some(HashingAlgorithm::Sha256),
    )
}

fn rsa_pair(s: &mut Session) -> Checked<(Identifier, Identifier)> {
    kit::key_pair(
        s,
        CryptographicAlgorithm::Rsa,
        Some(2048),
        None,
        SIGN,
        VERIFY,
    )
}

// --- KMIP 3.0: key encapsulation and post-quantum keys ---------------------------------------

fn encapsulation(s: &mut Session) {
    // With the bytes sent to the peer, which each mechanism fixes: FIPS 203,
    // table 3, and the RSA modulus (SP 800-56B, 7.2.1.2).
    let mechanisms = [
        (
            "ML-KEM-768",
            CryptographicAlgorithm::MlKem768,
            None,
            KemAlgorithm::Mlkem,
            1088,
        ),
        (
            "RSA-2048, RSASVE",
            CryptographicAlgorithm::Rsa,
            Some(2048),
            KemAlgorithm::Rsasve,
            256,
        ),
    ];
    for (variant, algorithm, bits, kem, length) in mechanisms {
        // [operations/encapsulate/each-algorithm]
        // With a public key the server makes a new secret, which it keeps, and the data that give
        // it to who has the private one, with the length of that algorithm.
        // It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
        // KMIP: Encapsulate (6.1.22 in 3.0).
        // It sends, in KMIP 3.0, for RSA-2048, RSASVE:
        //   <Operation type="Enumeration" value="Encapsulate"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
        //     </CryptographicParameters>
        //   </RequestPayload>
        s.check(
            Area::Operation,
            "Encapsulate",
            variant,
            &format!("Create Key Pair ({variant}); Activate; Encapsulate with the public key ({length} bytes of Data); Get the new Secret Data"),
            |s| {
                since(s, Version::V3_0, "Encapsulate")?;
                let (_, public) = kem_pair(s, algorithm, bits)?;
                let (secret, data) = encapsulate(s, &public, kem)?;
                s.note(format!("{} bytes encapsulated", data.len()));
                ensure(data.len() == length, || {
                    format!("{} bytes of Data, expected {length}", data.len())
                })?;
                shared_secret(s, &secret, kem).map(|_| ())
            },
        );
        // [operations/decapsulate/each-algorithm]
        // From the data of an Encapsulate, the private key gives the same secret, in another
        // object.
        // It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
        // KMIP: Decapsulate (6.1.15 in 3.0); Encapsulate (6.1.22 in 3.0).
        // It sends, in KMIP 3.0, for RSA-2048, RSASVE:
        //   <Operation type="Enumeration" value="Decapsulate"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(
            Area::Operation,
            "Decapsulate",
            variant,
            &format!("Create Key Pair ({variant}); Activate; Encapsulate; Decapsulate with the private key; Get both Secret Data, which must be two objects with the same secret"),
            |s| {
                since(s, Version::V3_0, "Decapsulate")?;
                let (private, public) = kem_pair(s, algorithm, bits)?;
                decapsulates(s, &private, &public, kem)
            },
        );
    }

    post_quantum_formats(s);
    // [signatures/ml-dsa-65]
    // A signature made with a Context String is Valid with the same one, and is not with another.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
    //       <ContextString type="ByteString" value="6B6D69706B6974"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        Area::Signature,
        "ML-DSA-65",
        "with a Context String",
        "Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the same Context String (valid), then with another",
        |s| {
            since(s, Version::V3_0, "Context String")?;
            let (private, public) =
                kit::key_pair(s, CryptographicAlgorithm::MlDsa65, None, None, SIGN, VERIFY)?;
            let with = |context: &str| CryptographicParameters {
                cryptographic_algorithm: Some(CryptographicAlgorithm::MlDsa65.into()),
                context_string: Some(context.as_bytes().to_vec()),
                ..CryptographicParameters::default()
            };
            let data = kit::bytes(45, 32);
            let signature = s
                .go("Sign", |c| {
                    c.sign(&private, data.clone()).parameters(with("kmipkit"))
                })?
                .signature_data
                .ok_or_else(|| Fail::wrong("no Signature Data"))?;
            let same = s.go("Signature Verify", |c| {
                c.signature_verify(&public, data.clone(), signature.clone())
                    .parameters(with("kmipkit"))
            })?;
            ensure(
                same.validity_indicator == Some(ValidityIndicator::Valid.into()),
                || format!("the signature is {:?}", same.validity_indicator),
            )?;
            let what = "Signature Verify (another Context String)";
            expect_invalid(s, what, |s| {
                Ok(s.go(what, |c| {
                    c.signature_verify(&public, data.clone(), signature.clone())
                        .parameters(with("another"))
                })?
                .validity_indicator)
            })
        },
    );
}

/// A key pair that everybody has, for *Register*
/// (verifications/post-quantum/README.md).
struct Known {
    /// PKCS#8, with the seed and the key.
    private: &'static [u8],
    /// SubjectPublicKeyInfo.
    public: &'static [u8],
    seed_length: usize,
}

const ML_DSA: Known = Known {
    private: include_bytes!("../../../post-quantum/ml-dsa-65.key.der"),
    public: include_bytes!("../../../post-quantum/ml-dsa-65.pub.der"),
    seed_length: 32,
};
const ML_KEM: Known = Known {
    private: include_bytes!("../../../post-quantum/ml-kem-768.key.der"),
    public: include_bytes!("../../../post-quantum/ml-kem-768.pub.der"),
    seed_length: 64,
};

/// The bytes of a SubjectPublicKeyInfo of these before the key.
const PUBLIC_HEADER: usize = 22;

impl Known {
    fn seed(&self) -> &'static [u8] {
        &self.private[30..30 + self.seed_length]
    }

    fn key(&self) -> &'static [u8] {
        &self.private[30 + self.seed_length + 4..]
    }

    /// The sizes of FIPS 203 and 204, in bits.
    fn bits(&self, private: bool) -> i32 {
        let public = self.public.len() - PUBLIC_HEADER;
        let bytes = if private { self.key().len() } else { public };
        i32::try_from(bytes * 8).expect("a few thousand")
    }

    fn algorithm(&self) -> CryptographicAlgorithm {
        match self.seed_length {
            64 => CryptographicAlgorithm::MlKem768,
            _ => CryptographicAlgorithm::MlDsa65,
        }
    }

    fn block(&self, format: KeyFormatType, private: bool) -> KeyBlock {
        let bytes = match (format, private) {
            // KMIP 3.0, 3.4: with both, more servers take it.
            (KeyFormatType::SeedPrivateKey, _) => {
                let material = KeyMaterial::SeedPrivateKey {
                    seed: Some(self.seed().to_vec().into()),
                    key: Some(self.key().to_vec().into()),
                };
                return kit::transparent_block(material, self.algorithm(), self.bits(private));
            }
            (KeyFormatType::Raw, false) => &self.public[PUBLIC_HEADER..],
            (_, true) => self.private,
            (_, false) => self.public,
        };
        kit::key_block(format, bytes, self.algorithm(), self.bits(private))
    }

    /// Whether what came back is this key: a server may write it in another
    /// of the ways its format has, with the seed, the key or both.
    fn is(&self, block: &KeyBlock, private: bool) -> bool {
        let has = |bytes: &[u8], part: &[u8]| bytes.windows(part.len()).any(|found| found == part);
        match block.key_material() {
            Some(KeyMaterial::Bytes(der)) if private => {
                has(der, self.seed()) || has(der, self.key())
            }
            Some(KeyMaterial::Bytes(der)) => **der == *self.public,
            Some(KeyMaterial::SeedPrivateKey { seed, key }) => {
                seed.as_ref().is_none_or(|seed| **seed == *self.seed())
                    && key.as_ref().is_none_or(|key| **key == *self.key())
            }
            _ => false,
        }
    }
}

/// *Encapsulate* and *Decapsulate* with the keys of a pair: the same secret.
fn decapsulates(
    s: &mut Session,
    private: &Identifier,
    public: &Identifier,
    kem: KemAlgorithm,
) -> Checked {
    let (sent, data) = encapsulate(s, public, kem)?;
    let received = s
        .go("Decapsulate", |c| {
            c.decapsulate(private, data).parameters(kem_parameters(kem))
        })?
        .unique_identifier;
    s.track(&received);
    ensure(sent != received, || {
        "Decapsulate answers with the object Encapsulate made".into()
    })?;
    let sent = shared_secret(s, &sent, kem)?;
    let received = shared_secret(s, &received, kem)?;
    ensure(sent == received, || {
        "Decapsulate recovers another secret than Encapsulate made".into()
    })
}

/// The keys of a post-quantum pair in the formats of KMIP 3.0: as the server
/// gives those it made, and one it is given.
fn post_quantum_formats(s: &mut Session) {
    let kem = ("ML-KEM", "ML-KEM-768", ML_KEM_768, &ML_KEM);
    let dsa = ("ML-DSA", "ML-DSA-65", ML_DSA_65, &ML_DSA);
    for ((family, name, kind, known), private, format, title) in [
        (kem, true, KeyFormatType::SeedPrivateKey, "Seed Private Key"),
        (kem, true, KeyFormatType::Pkcs8, "PKCS#8"),
        (kem, false, KeyFormatType::X509, "X.509"),
        (dsa, true, KeyFormatType::SeedPrivateKey, "Seed Private Key"),
        (dsa, true, KeyFormatType::Pkcs8, "PKCS#8"),
        (dsa, false, KeyFormatType::X509, "X.509"),
    ] {
        let of = if private { "private" } else { "public" };
        let row = format!(
            "{family} {} Key: {title}",
            if private { "Private" } else { "Public" }
        );
        // [key-formats/post-quantum/generated]
        // Get gives a key of a pair that the server made in that format, and its bytes are those of
        // a key of that algorithm.
        // It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8 |
        // ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
        // 4.29 in 3.0).
        // It sends, in KMIP 3.0, for ML-DSA Private Key: Seed Private Key (in the others change
        // KeyFormatType):
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
        //   </RequestPayload>
        s.check(
            Area::KeyFormat,
            &row,
            "generated by the server",
            &format!("Create Key Pair ({name}); Get the {of} key (Key Format Type: {title})"),
            |s| {
                since(s, Version::V3_0, name)?;
                let pair = if family == "ML-KEM" {
                    kem_pair(s, CryptographicAlgorithm::MlKem768, None)?
                } else {
                    let algorithm = CryptographicAlgorithm::MlDsa65;
                    kit::key_pair(s, algorithm, None, None, SIGN, VERIFY)?
                };
                let id = if private { pair.0 } else { pair.1 };
                let block = kit::get_block(s, &id, Some(format))?;
                expect_format(&block, format)?;
                is_that_key(&block, kind, private, known.seed_length)
            },
        );
        let (use_of_it, sent) = if private && family == "ML-KEM" {
            (
                true,
                "Encapsulate with its public key and Decapsulate with it",
            )
        } else {
            (
                private,
                "Sign with it and Signature Verify with its public key",
            )
        };
        let otherwise = if use_of_it {
            format!("; if it does not leave the server, {sent}")
        } else {
            String::new()
        };
        // [key-formats/post-quantum/registered]
        // The server takes a key made elsewhere in that format, and gives it back the same, or uses
        // it as that key if it does not let it out.
        // It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8 |
        // ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
        // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in
        // 2.0 and 2.1, 4.29 in 3.0).
        // It sends, in KMIP 3.0, for ML-KEM Private Key: Seed Private Key (in the others change
        // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, Key, KeyFormatType
        // and more):
        //   <Operation type="Enumeration" value="Register"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="PrivateKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
        //       <CryptographicLength type="Integer" value="19200"/>
        //       <CryptographicUsageMask type="Integer" value="Decrypt UnwrapKey"/>
        //       <Name type="TextString" value="$NAME_0"/>
        //     </Attributes>
        //     <PrivateKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
        //         <KeyValue>
        //           <KeyMaterial>
        //             <Seed type="ByteString" value="(64 bytes)"/>
        //             <Key type="ByteString" value="(2400 bytes)"/>
        //           </KeyMaterial>
        //         </KeyValue>
        //         <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
        //         <CryptographicLength type="Integer" value="19200"/>
        //       </KeyBlock>
        //     </PrivateKey>
        //   </RequestPayload>
        s.check(
            Area::KeyFormat,
            &row,
            "registered",
            &format!("Register (a {of} key of {name}, {title}); Get (the same){otherwise}"),
            |s| {
                since(s, Version::V3_0, name)?;
                let id = register_known(s, known, format, private)?;
                match kit::get_block(s, &id, Some(format)) {
                    // What a server may do, and says nothing of the format:
                    // that it read the key is told by using it.
                    Err(Fail(Outcome::Refused { reason, .. }))
                        if private && reason == "Not Extractable" =>
                    {
                        used(s, known, &id)?;
                        s.note("the key does not leave the server: proved by its use");
                        Ok(())
                    }
                    block => {
                        let block = block?;
                        expect_format(&block, format)?;
                        ensure(known.is(&block, private), || {
                            "Get returned another key than the one registered".into()
                        })
                    }
                }
            },
        );
    }
}

fn expect_format(block: &KeyBlock, format: KeyFormatType) -> Checked {
    ensure(block.key_format_type == format, || {
        format!("the key came as {}", block.key_format_type)
    })
}

/// Registers one key of a known pair, for what it is for.
fn register_known(
    s: &mut Session,
    known: &Known,
    format: KeyFormatType,
    private: bool,
) -> Checked<Identifier> {
    let algorithm = known.algorithm();
    let (of_private, of_public) = match algorithm {
        CryptographicAlgorithm::MlKem768 => kem_usage(),
        _ => (SIGN, VERIFY),
    };
    let block = known.block(format, private);
    let (object, usage) = if private {
        (ManagedObject::PrivateKey(block), of_private)
    } else {
        (ManagedObject::PublicKey(block), of_public)
    };
    let attributes = kit::key_attributes(algorithm, known.bits(private), usage);
    kit::register(s, object, attributes)
}

/// Uses a registered private key of a known pair with its public key, which
/// is registered apart: only the right one fits.
fn used(s: &mut Session, known: &Known, private: &Identifier) -> Checked {
    let public = match register_known(s, known, KeyFormatType::X509, false) {
        Err(Fail(Outcome::Refused { .. })) => register_known(s, known, KeyFormatType::Raw, false)?,
        registered => registered?,
    };
    kit::activate(s, private)?;
    kit::activate(s, &public)?;
    if known.seed_length == 64 {
        decapsulates(s, private, &public, KemAlgorithm::Mlkem)
    } else {
        server_signature(s, private, &public, None, false)
    }
}

/// Whether a key block has a key of this kind: the *Seed* or the *Key* of a
/// *Seed Private Key* (FIPS 203 and 204 say how long the seed is), a
/// PrivateKeyInfo of the algorithm, or its SubjectPublicKeyInfo.
fn is_that_key(block: &KeyBlock, kind: Kind, private: bool, seed_length: usize) -> Checked {
    if let Some(KeyMaterial::SeedPrivateKey { seed, key }) = block.key_material() {
        let right = match seed {
            Some(seed) => seed.len() == seed_length,
            None => key.as_ref().is_some_and(|key| !key.is_empty()),
        };
        return ensure(right, || {
            "the Seed Private Key has neither a Seed as long as the standard says nor a Key".into()
        });
    }
    let Kind::Spki(start, length) = kind else {
        unreachable!("a post-quantum kind");
    };
    let der = kit::block_bytes(block)?;
    if !private {
        return ensure(
            der.starts_with(start) && der.len() == start.len() + length,
            || "it is not a SubjectPublicKeyInfo of the algorithm".into(),
        );
    }
    // SEQUENCE, its length, the version, and the same AlgorithmIdentifier as
    // in the public key.
    let algorithm = &start[4..17];
    let found = der.windows(algorithm.len()).take(16);
    ensure(
        der.first() == Some(&0x30) && found.into_iter().any(|bytes| bytes == algorithm),
        || "it is not a PrivateKeyInfo of the algorithm".into(),
    )
}

/// The secret an encapsulation made: 32 bytes for ML-KEM (FIPS 203); what
/// RSASVE gives, KMIP does not say how long.
fn shared_secret(s: &mut Session, id: &Identifier, kem: KemAlgorithm) -> Checked<Vec<u8>> {
    let secret = kit::bytes_of(s, id, ObjectType::SecretData)?;
    let right = match kem {
        KemAlgorithm::Mlkem => secret.len() == 32,
        _ => !secret.is_empty(),
    };
    ensure(right, || format!("a secret of {} bytes", secret.len()))?;
    Ok(secret)
}

/// What the private and the public key of an encapsulation are for. KMIP has
/// no usage of its own for it; these are those of agreeing on a key.
pub(super) fn kem_usage() -> (CryptographicUsageMask, CryptographicUsageMask) {
    (
        CryptographicUsageMask::UNWRAP_KEY | CryptographicUsageMask::DECRYPT,
        CryptographicUsageMask::WRAP_KEY | CryptographicUsageMask::ENCRYPT,
    )
}

/// *Create Key Pair* and *Activate*, for key encapsulation.
fn kem_pair(
    s: &mut Session,
    algorithm: CryptographicAlgorithm,
    bits: Option<i32>,
) -> Checked<(Identifier, Identifier)> {
    let (private, public) = kem_usage();
    kit::key_pair(s, algorithm, bits, None, private, public)
}

fn kem_parameters(kem: KemAlgorithm) -> CryptographicParameters {
    CryptographicParameters {
        kem_algorithm: Some(kem.into()),
        ..CryptographicParameters::default()
    }
}

/// *Encapsulate*: the new secret and what is sent to the peer.
fn encapsulate(
    s: &mut Session,
    public: &Identifier,
    kem: KemAlgorithm,
) -> Checked<(Identifier, Vec<u8>)> {
    let answer = s.go("Encapsulate", |c| {
        c.encapsulate(public).parameters(kem_parameters(kem))
    })?;
    s.track(&answer.unique_identifier);
    Ok((answer.unique_identifier, answer.data.to_vec()))
}
