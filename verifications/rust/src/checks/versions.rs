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
    ObjectDefaults,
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

    s.check(
        AREA,
        "Unique Identifier: a Name Reference (3.0)",
        "Get of an object by its Name",
        "Create (AES-256, Name); Get (Unique Identifier: a Name Reference)",
        |s| {
            since(s, Version::V3_0, "Name Reference")?;
            let name = s.name();
            let created = s.go("Create", |c| {
                c.create_aes_key(256).name(&name).usage(cipher_usage())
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
        c.create_aes_key(256)
            .usage(cipher_usage())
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
        .create_aes_key(256)
        .name(&name)
        .usage(cipher_usage())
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
        s.track_system(&name.into());
    }
    for id in found.iter().flat_map(|found| &found.unique_identifiers) {
        s.track(id);
    }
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
    Ok(pending)
}

fn since_2_1(s: &mut Session) {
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
