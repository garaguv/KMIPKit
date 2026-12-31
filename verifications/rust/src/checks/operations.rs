//! One or more checks for every operation of KMIP 2.0 and 2.1, the ones the
//! server says it does not support included. Those KMIP 3.0 adds are in
//! [`versions`](super::versions).

use kmipkit::Version;
use kmipkit::protocol::attributes::{
    AlternativeName, ApplicationSpecificInformation, Attribute, CryptographicParameters, Link,
    Name, RevocationReason, UsageLimits, VendorAttribute,
};
use kmipkit::protocol::credential::{Credential, Ticket};
use kmipkit::protocol::objects::{Certificate, KeyBlock, ManagedObject};
use kmipkit::protocol::operations::{
    AdjustmentValue, AttributeReference, Constraint, Constraints, DefaultsInformation,
    DerivationParameters, KeyPurpose, LeaseTime, NotifyRequest, ObjectDefaults, ObjectTypes,
    ProtocolVersion, PutRequest, Right, Rights,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    AdjustmentType, AlternativeNameType, BlockCipherMode, CertificateRequestType, CertificateType,
    CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod, EndpointRole, Enumeration,
    HashingAlgorithm, InteropFunction, LinkType, ObjectType, PaddingMethod, PutFunction,
    QueryFunction, RevocationReasonCode, SplitKeyMethod, State, Tag, UsageLimitsUnit,
    ValidityIndicator,
};
use kmipkit::ttlv::Value;
use kmipkit::vendors::cosmian;
use kmipkit::{Client, Error};
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, PKeyRef};
use openssl::x509::{X509, X509Req};

use super::objects::public_of;
use crate::harness::{Area, Checked, Fail, Outcome, Reach, Session, Way, ensure};
use crate::kit::{self, cipher_usage, mac_usage};
use crate::local;
use crate::settings;

const OP: Area = Area::Operation;

pub fn run(s: &mut Session) {
    discovery(s);
    life_cycle(s);
    storing(s);
    attributes(s);
    cryptography(s);
    key_derivation_and_rotation(s);
    certificates(s);
    split_keys(s);
    sessions(s);
    unsupported(s);
}

fn gcm() -> CryptographicParameters {
    kit::mode(CryptographicAlgorithm::Aes, BlockCipherMode::Gcm, None)
}

/// The answer to a request about an asynchronous request nobody made. A
/// server that has the operation either answers or says the value is not
/// one of its own (*Invalid Asynchronous Correlation Value*, the reason
/// KMIP gives the operation for that): both pass. Any other refusal does
/// not.
fn unknown_value<T>(s: &mut Session, answer: Checked<T>) -> Checked {
    match answer {
        Ok(_) => Ok(()),
        Err(Fail(Outcome::Refused { reason, .. }))
            if reason == "Invalid Asynchronous Correlation Value" =>
        {
            s.note("the server says the value is not one of its own, as KMIP has it say");
            Ok(())
        }
        Err(other) => Err(other),
    }
}

// --- Discover Versions, Query, Ping, Log ----------------------------------------

fn discovery(s: &mut Session) {
    let version = s.version();
    // [operations/discover-versions/without-a-list]
    // The server says every version it has, and that of this connection is one of them.
    // KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DiscoverVersions"/>
    //   <RequestPayload/>
    s.check(
        OP,
        "Discover Versions",
        "without a list",
        "Discover Versions with no Protocol Version",
        |s| {
            let answer = s.go("Discover Versions", |c| c.discover_versions())?;
            let listed: Vec<String> = answer
                .protocol_versions
                .iter()
                .map(|v| format!("{}.{}", v.major, v.minor))
                .collect();
            s.note(format!("versions: {}", listed.join(", ")));
            ensure(
                answer
                    .protocol_versions
                    .contains(&ProtocolVersion::from(version)),
                || format!("{version} is not among {listed:?}"),
            )
        },
    );
    // [operations/discover-versions/with-the-client-s-list]
    // Asked for three versions, the server answers with those of the three that it has, in its
    // order of preference, and no other.
    // KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DiscoverVersions"/>
    //   <RequestPayload>
    //     <ProtocolVersion>
    //       <ProtocolVersionMajor type="Integer" value="3"/>
    //       <ProtocolVersionMinor type="Integer" value="0"/>
    //     </ProtocolVersion>
    //     <ProtocolVersion>
    //       <ProtocolVersionMajor type="Integer" value="2"/>
    //       <ProtocolVersionMinor type="Integer" value="1"/>
    //     </ProtocolVersion>
    //     <ProtocolVersion>
    //       <ProtocolVersionMajor type="Integer" value="2"/>
    //       <ProtocolVersionMinor type="Integer" value="0"/>
    //     </ProtocolVersion>
    //   </RequestPayload>
    s.check(
        OP,
        "Discover Versions",
        "with the client's list",
        "Discover Versions with Protocol Version 3.0, 2.1, 2.0",
        |s| {
            let answer = s.go("Discover Versions", |c| {
                c.discover_versions().with(|request| {
                    request.protocol_versions = kmipkit::Version::ALL
                        .iter()
                        .copied()
                        .rev()
                        .map(ProtocolVersion::from)
                        .collect();
                })
            })?;
            let listed: Vec<(i32, i32)> = answer
                .protocol_versions
                .iter()
                .map(|v| (v.major, v.minor))
                .collect();
            // Those of the list the server also says it has without one.
            let shared: Vec<(i32, i32)> = s
                .go("Discover Versions", |c| c.discover_versions())?
                .protocol_versions
                .iter()
                .map(|v| (v.major, v.minor))
                .filter(|v| [(3, 0), (2, 1), (2, 0)].contains(v))
                .collect();
            ensure(!listed.is_empty() && listed == shared, || {
                format!("the server answered {listed:?}, expected the versions shared: {shared:?}")
            })
        },
    );

    // [operations/query/operations-objects-server]
    // The server says its operations, its types of object and who it is: none of the three may be
    // missing.
    // It makes 2 checks: Query | Server Information.
    // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Server Information (7.31 in 2.0,
    // 7.37 in 2.1, 7.38 in 3.0).
    // It sends, in KMIP 2.1, for Query:
    //   <Operation type="Enumeration" value="Query"/>
    //   <RequestPayload>
    //     <QueryFunction type="Enumeration" value="QueryOperations"/>
    //     <QueryFunction type="Enumeration" value="QueryObjects"/>
    //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Query",
        "operations, objects, server information",
        "Query with Query Operations, Query Objects, Query Server Information",
        |s| {
            let functions = [
                QueryFunction::QueryOperations,
                QueryFunction::QueryObjects,
                QueryFunction::QueryServerInformation,
            ];
            let answer = s.go("Query", |c| c.query(functions))?;
            let operations: Vec<String> =
                answer.operations.iter().map(ToString::to_string).collect();
            s.note(format!("operations: {}", operations.join(", ")));
            let objects: Vec<String> = answer
                .object_types
                .iter()
                .map(ToString::to_string)
                .collect();
            s.note(format!("object types: {}", objects.join(", ")));
            s.note(format!("vendor: {:?}", answer.vendor_identification));
            ensure(!answer.operations.is_empty(), || "no operations".into())?;
            ensure(!answer.object_types.is_empty(), || "no object types".into())?;
            ensure(answer.server_information.is_some(), || {
                "no Server Information".into()
            })
        },
    );
    s.also(Area::BaseObject, "Server Information");

    let others: [(QueryFunction, &str, Option<&str>); 11] = [
        (
            QueryFunction::QueryApplicationNamespaces,
            "Query Application Namespaces",
            None,
        ),
        (
            QueryFunction::QueryExtensionList,
            "Query Extension List",
            Some("Extension Information"),
        ),
        (
            QueryFunction::QueryExtensionMap,
            "Query Extension Map",
            Some("Extension Information"),
        ),
        (
            QueryFunction::QueryAttestationTypes,
            "Query Attestation Types",
            None,
        ),
        (
            QueryFunction::QueryRNGs,
            "Query RNGs",
            Some("RNG Parameters"),
        ),
        (
            QueryFunction::QueryValidations,
            "Query Validations",
            Some("Validation Information"),
        ),
        (
            QueryFunction::QueryProfiles,
            "Query Profiles",
            Some("Profile Information"),
        ),
        (
            QueryFunction::QueryCapabilities,
            "Query Capabilities",
            Some("Capability Information"),
        ),
        (
            QueryFunction::QueryClientRegistrationMethods,
            "Query Client Registration Methods",
            None,
        ),
        (
            QueryFunction::QueryDefaultsInformation,
            "Query Defaults Information",
            None,
        ),
        (
            QueryFunction::QueryStorageProtectionMasks,
            "Query Storage Protection Masks",
            None,
        ),
    ];
    for (function, label, base_object) in others {
        // The operation works when the server answers; the base object
        // counts as supported only if the answer carries it.
        // [operations/query/other-functions]
        // The server answers each of the other functions of Query. What it answers is looked at in
        // the base objects.
        // It makes 11 checks: Query Application Namespaces | Query Extension List | Query Extension
        // Map | Query Attestation Types | and more.
        // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
        // It sends, in KMIP 2.1, for Query Application Namespaces (in the others change
        // QueryFunction):
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryApplicationNamespaces"/>
        //   </RequestPayload>
        s.check(OP, "Query", label, &format!("Query with {label}"), |s| {
            s.go("Query", |c| c.query([function])).map(|_| ())
        });
        let Some(base_object) = base_object else {
            continue;
        };
        // [base-objects/of-query]
        // The answer to that function has the structure it asks for. One of a server that has
        // nothing to tell of is not run, and is no failure.
        // It makes 6 checks: Extension Information: returned by Query Extension List | Extension
        // Information: returned by Query Extension Map | RNG Parameters: returned by Query RNGs |
        // Validation Information: returned by Query Validations | and more.
        // KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
        // It sends, in KMIP 2.1, for RNG Parameters: returned by Query RNGs:
        //   <Operation type="Enumeration" value="Query"/>
        //   <RequestPayload>
        //     <QueryFunction type="Enumeration" value="QueryRNGs"/>
        //   </RequestPayload>
        s.check(
            Area::BaseObject,
            base_object,
            &format!("returned by {label}"),
            &format!("Query with {label}"),
            |s| {
                let answer = s.go("Query", |c| c.query([function]))?;
                let count = match function {
                    QueryFunction::QueryExtensionList | QueryFunction::QueryExtensionMap => {
                        answer.extension_information.len()
                    }
                    QueryFunction::QueryRNGs => answer.rng_parameters.len(),
                    QueryFunction::QueryValidations => answer.validation_information.len(),
                    QueryFunction::QueryProfiles => answer.profile_information.len(),
                    _ => answer.capability_information.len(),
                };
                if count == 0 {
                    // It has none to tell of, which is an answer.
                    let why = format!("the server offers no {base_object}");
                    return Err(Fail(Outcome::NotRun(why)));
                }
                Ok(())
            },
        );
    }

    // [operations/ping/plain]
    // The server answers a request that has nothing in it.
    // KMIP: Ping (6.1.36 in 2.1, 6.1.43 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Ping"/>
    //   <RequestPayload/>
    s.check(OP, "Ping", "plain", "Ping", |s| {
        s.go("Ping", |c| c.ping()).map(|_| ())
    });
    // [operations/log/a-message]
    // The server takes a line for its log.
    // KMIP: Log (6.1.28 in 2.0, 6.1.29 in 2.1, 6.1.35 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Log"/>
    //   <RequestPayload>
    //     <LogMessage type="TextString" value="kmipkit-interop: a line for the server's log"/>
    //   </RequestPayload>
    s.check(OP, "Log", "a message", "Log with a Log Message", |s| {
        s.go("Log", |c| {
            c.log("kmipkit-interop: a line for the server's log")
        })
        .map(|_| ())
    });
}

// --- Create, Activate, Revoke, Destroy, Locate, Check ---------------------------

fn life_cycle(s: &mut Session) {
    // [operations/create/aes-256-symmetric-key]
    // The server makes an AES key: Get gives 32 bytes, and its State is Pre-Active because no
    // Activation Date was asked for.
    // KMIP: Create (6.1.8); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP,
        "Create",
        "AES-256 symmetric key",
        "Create (Symmetric Key, AES, 256, Encrypt|Decrypt, Name); Get; Get Attributes (State)",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let key = kit::get_bytes(s, &id)?;
            ensure(key.len() == 32, || {
                format!("the key has {} bytes", key.len())
            })?;
            kit::expect_state(s, &id, State::PreActive)
        },
    );

    // [operations/get/a-deactivated-key]
    // The server still gives a key that is Deactivated: somebody may have to decrypt what it
    // encrypted.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
    // 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Get",
        "a Deactivated key",
        "Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get",
        |s| {
            let id = kit::active_aes(s, 256, cipher_usage())?;
            if s.version() >= Version::V3_0 {
                s.go("Deactivate", |c| c.deactivate(&id))?;
            } else {
                kit::revoke(s, &id, RevocationReasonCode::CessationOfOperation)?;
            }
            kit::expect_state(s, &id, State::Deactivated)?;
            let key = kit::get_bytes(s, &id)?;
            ensure(key.len() == 32, || {
                format!("the key has {} bytes", key.len())
            })
        },
    );
    // [operations/get/a-compromised-key]
    // The server still gives a key that is Compromised: somebody may have to decrypt what it
    // encrypted.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
    // 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Get",
        "a Compromised key",
        "Create; Activate; Revoke (Key Compromise); Get",
        |s| {
            let id = kit::active_aes(s, 256, cipher_usage())?;
            kit::revoke(s, &id, RevocationReasonCode::KeyCompromise)?;
            kit::expect_state(s, &id, State::Compromised)?;
            let key = kit::get_bytes(s, &id)?;
            ensure(key.len() == 32, || {
                format!("the key has {} bytes", key.len())
            })
        },
    );

    // [operations/activate/a-pre-active-key]
    // A key that is Pre-Active is Active after it.
    // KMIP: Activate (6.1.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Activate"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Activate",
        "a Pre-Active key",
        "Create; Activate; Get Attributes (State)",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            kit::activate(s, &id)?;
            kit::expect_state(s, &id, State::Active)
        },
    );

    // [operations/revoke/cessation-of-operation]
    // An Active key that is revoked because it is no longer used stops being Active: it is
    // Deactivated in KMIP 2.x, and Compromised in 3.0, which has Deactivate for the other.
    // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Revocation Reason (4.47 in 2.0
    // and 2.1, 4.53 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Revoke"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <RevocationReason>
    //       <RevocationReasonCode type="Enumeration" value="CessationOfOperation"/>
    //       <RevocationMessage type="TextString" value="kmipkit interoperability test"/>
    //     </RevocationReason>
    //   </RequestPayload>
    s.check(
        OP,
        "Revoke",
        "Cessation of Operation",
        "Create; Activate; Revoke (Cessation of Operation); Get Attributes (State)",
        |s| {
            let id = kit::active_aes(s, 256, cipher_usage())?;
            kit::revoke(s, &id, RevocationReasonCode::CessationOfOperation)?;
            // KMIP 3.0 (6.1.51): Compromised, whatever the reason is.
            let state = if s.version() >= Version::V3_0 {
                State::Compromised
            } else {
                State::Deactivated
            };
            kit::expect_state(s, &id, state)
        },
    );
    // [operations/revoke/key-compromise-with-a-compromise]
    // An Active key that is revoked because somebody else may have it is Compromised, and the
    // server takes the date since when.
    // KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Compromise Occurrence Date
    // (4.11); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Revoke"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <RevocationReason>
    //       <RevocationReasonCode type="Enumeration" value="KeyCompromise"/>
    //     </RevocationReason>
    //     <CompromiseOccurrenceDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Revoke",
        "Key Compromise with a Compromise Occurrence Date",
        "Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes (State)",
        |s| {
            let id = kit::active_aes(s, 256, cipher_usage())?;
            let reason = RevocationReason {
                code: RevocationReasonCode::KeyCompromise.into(),
                message: None,
            };
            s.go("Revoke", |c| c.revoke(&id, reason).compromised_at(1_700_000_000))?;
            kit::expect_state(s, &id, State::Compromised)
        },
    );

    // [operations/destroy/a-pre-active-key]
    // After it, Get of the key fails; if the server still has its record, the State is Destroyed.
    // KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Destroy"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Destroy",
        "a Pre-Active key",
        "Create; Get; Destroy; Get (must fail); Get Attributes (State)",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            // Without this, a server that refuses every Get would pass.
            kit::get_bytes(s, &id)?;
            s.go("Destroy", |c| c.destroy(&id))?;
            match s.go("Get", |c| c.get(&id)) {
                Err(Fail(Outcome::Refused { reason, .. })) => {
                    s.note(format!("Get after Destroy: {reason}"));
                }
                Err(other) => return Err(other),
                Ok(_) => return Err(Fail::wrong("Get returns the key after Destroy")),
            }
            match kit::state(s, &id) {
                Ok(state) => ensure(state == State::Destroyed, || {
                    format!("the State after Destroy is {state}")
                }),
                // A server may forget a destroyed object altogether, and says so.
                Err(Fail(Outcome::Refused { reason, .. })) if kit::is_gone(&reason) => {
                    s.note(format!("Get Attributes after Destroy: {reason}"));
                    Ok(())
                }
                Err(other) => Err(other),
            }
        },
    );
    // [operations/destroy/an-active-key-is-refused]
    // An Active key cannot be destroyed: the server refuses. That is what passes.
    // KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Destroy"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Destroy",
        "an Active key is refused",
        "Create; Activate; Destroy (must fail)",
        |s| {
            let id = kit::active_aes(s, 256, cipher_usage())?;
            match s.go("Destroy", |c| c.destroy(&id)) {
                Err(Fail(Outcome::Refused { reason, .. })) => {
                    s.note(format!("refused with {reason}"));
                    Ok(())
                }
                Err(other) => Err(other),
                Ok(_) => Err(Fail::wrong("an Active key was destroyed")),
            }
        },
    );

    // [operations/locate/by-name]
    // Locate by a Name gives the one object that has it.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP,
        "Locate",
        "by Name",
        "Create with a Name; Locate (Name)",
        |s| {
            let name = s.name();
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(128, KeyPurpose::Encrypt)
                        .unwrap()
                        .name(&name)
                })?
                .unique_identifier;
            s.track(&id);
            let found = s.go("Locate", |c| c.locate().name(&name))?;
            ensure(found.unique_identifiers == [id.clone()], || {
                format!(
                    "Locate found {:?}, expected [{id}]",
                    found.unique_identifiers
                )
            })
        },
    );
    // [operations/locate/by-several-attributes]
    // Every attribute has to match: Locate finds the key by four of them, and nothing when any of
    // the last three has another value.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <ObjectType type="Enumeration" value="SymmetricKey"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="192"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP,
        "Locate",
        "by several attributes",
        "Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); Locate (Name and another value of each of the other three in turn, which must find nothing)",
        |s| {
            let name = s.name();
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(192, KeyPurpose::Encrypt).unwrap().name(&name)
                })?
                .unique_identifier;
            s.track(&id);
            let found = s.go("Locate", |c| {
                c.locate()
                    .name(&name)
                    .attribute(Attribute::ObjectType(ObjectType::SymmetricKey.into()))
                    .attribute(Attribute::CryptographicAlgorithm(
                        CryptographicAlgorithm::Aes.into(),
                    ))
                    .attribute(Attribute::CryptographicLength(192))
            })?;
            ensure(found.unique_identifiers == [id.clone()], || {
                format!(
                    "Locate found {:?}, expected [{id}]",
                    found.unique_identifiers
                )
            })?;
            for other in [
                Attribute::ObjectType(ObjectType::SecretData.into()),
                Attribute::CryptographicAlgorithm(CryptographicAlgorithm::TripleDes.into()),
                Attribute::CryptographicLength(256),
            ] {
                let none = s.go("Locate", |c| {
                    c.locate().name(&name).attribute(other.clone())
                })?;
                ensure(none.unique_identifiers.is_empty(), || {
                    format!(
                        "Locate with {other:?} still found {:?}",
                        none.unique_identifiers
                    )
                })?;
            }
            Ok(())
        },
    );
    // [operations/locate/maximum-items-and-offset-items]
    // Of three keys, Maximum Items 2 gives two, and Offset Items 2 the one that is left: together,
    // the three.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <MaximumItems type="Integer" value="2"/>
    //     <Attributes>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="$NAME_0"/>
    //         <ApplicationData type="TextString" value="paging"/>
    //       </ApplicationSpecificInformation>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP,
        "Locate",
        "Maximum Items and Offset Items",
        "Create three keys with one Application Specific Information; Locate (the attribute) with Maximum Items 2, then Offset Items 2",
        |s| {
            // What marks the three keys is an attribute a client makes up
            // and every version has. An Object Group, which this used, is
            // on some servers a group somebody has to create first.
            let group = ApplicationSpecificInformation {
                namespace: s.name(),
                data: Some("paging".into()),
            };
            let mut ids = Vec::new();
            for _ in 0..3 {
                let id = s
                    .go("Create", |c| {
                        c.create_aes_key(128, KeyPurpose::Encrypt).unwrap()
                            .attribute(Attribute::ApplicationSpecificInformation(group.clone()))
                    })?
                    .unique_identifier;
                s.track(&id);
                ids.push(id);
            }
            let by_group = || Attribute::ApplicationSpecificInformation(group.clone());
            let all = s.go("Locate", |c| c.locate().attribute(by_group()))?;
            ensure(same_ids(&all.unique_identifiers, &ids), || {
                format!(
                    "Locate (the attribute) found {:?}, expected {ids:?}",
                    all.unique_identifiers
                )
            })?;
            let first = s.go("Locate", |c| c.locate().attribute(by_group()).maximum_items(2))?;
            ensure(first.unique_identifiers.len() == 2, || {
                format!("Maximum Items 2 returned {}", first.unique_identifiers.len())
            })?;
            s.note(format!("Located Items: {:?}", first.located_items));
            let rest = s.go("Locate", |c| {
                c.locate()
                    .attribute(by_group())
                    .maximum_items(2)
                    .offset_items(2)
            })?;
            ensure(rest.unique_identifiers.len() == 1, || {
                format!("Offset Items 2 returned {}", rest.unique_identifiers.len())
            })?;
            let pages = [first.unique_identifiers, rest.unique_identifiers].concat();
            ensure(same_ids(&pages, &ids), || {
                format!("the two pages are {pages:?}, expected {ids:?}")
            })
        },
    );
    // [operations/locate/without-maximum-items-the-server-s]
    // A server that gives fewer objects than it says it found gives others from the Offset Items
    // on. Located Items is never less than what it gave.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes/>
    //   </RequestPayload>
    s.check(
        OP,
        "Locate",
        "without Maximum Items: the server's own limit, and Offset Items past it",
        "Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate again with Offset Items",
        |s| {
            let all = s.go("Locate", |c| c.locate())?;
            let returned = all.unique_identifiers.len();
            let Some(located) = all.located_items else {
                s.note(format!(
                    "{returned} identifiers, without Located Items: a limit of the server cannot be seen"
                ));
                return Ok(());
            };
            let located = usize::try_from(located)
                .map_err(|_| Fail::wrong(format!("Located Items is {located}")))?;
            ensure(located >= returned, || {
                format!("Located Items is {located}, and {returned} identifiers came back")
            })?;
            if located == returned {
                s.note(format!("every object came back: {returned}"));
                return Ok(());
            }
            s.note(format!(
                "without Maximum Items the server returns {returned} of {located} (Located Items)"
            ));
            let offset = i32::try_from(returned).unwrap_or(i32::MAX);
            let next = s.go("Locate", |c| c.locate().offset_items(offset))?;
            ensure(!next.unique_identifiers.is_empty(), || {
                format!("Offset Items {returned} returned nothing, of {located}")
            })?;
            ensure(
                next.unique_identifiers
                    .iter()
                    .all(|id| !all.unique_identifiers.contains(id)),
                || "Offset Items returned identifiers of the first answer".into(),
            )
        },
    );
    // [operations/locate/by-state]
    // An Active key is found by its Name and the State Active, and not by the State Pre-Active.
    // KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
    // 4.67 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <State type="Enumeration" value="Active"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP,
        "Locate",
        "by State",
        "Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active)",
        |s| {
            let name = s.name();
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(128, KeyPurpose::Encrypt)
                        .unwrap()
                        .name(&name)
                })?
                .unique_identifier;
            s.track(&id);
            kit::activate(s, &id)?;
            let state = |state: State| Attribute::State(state.into());
            let active = s.go("Locate", |c| {
                c.locate().name(&name).attribute(state(State::Active))
            })?;
            ensure(active.unique_identifiers == [id.clone()], || {
                format!("Locate (Active) found {:?}", active.unique_identifiers)
            })?;
            let pre = s.go("Locate", |c| {
                c.locate().name(&name).attribute(state(State::PreActive))
            })?;
            ensure(pre.unique_identifiers.is_empty(), || {
                format!("Locate (Pre-Active) found {:?}", pre.unique_identifiers)
            })
        },
    );

    // [operations/check/cryptographic-usage-mask]
    // A key that may encrypt passes a Check for Encrypt. For Sign the server refuses, or gives the
    // mask that is not met and no identifier.
    // KMIP: Check (6.1.7); Cryptographic Usage Mask (4.17 in 2.0 and 2.1, 4.19 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Check"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicUsageMask type="Integer" value="Encrypt"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Check",
        "Cryptographic Usage Mask",
        "Create (Encrypt|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or return a mask and no Unique Identifier)",
        |s| {
            let id = kit::active_aes(s, 256, cipher_usage())?;
            let allowed = s.go("Check", |c| c.check(&id).usage(CryptographicUsageMask::ENCRYPT))?;
            ensure(allowed.unique_identifier.as_ref() == Some(&id), || {
                format!("Check answered for {:?}", allowed.unique_identifier)
            })?;
            // KMIP 2.1 §6.1.8: if the client may not use the object so, the
            // server does not return the Unique Identifier, and returns the
            // attribute that caused the denial.
            match s.go("Check", |c| c.check(&id).usage(CryptographicUsageMask::SIGN)) {
                Ok(answer) => {
                    s.note(format!(
                        "Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask {:?}",
                        answer.cryptographic_usage_mask
                    ));
                    ensure(
                        answer.unique_identifier.is_none()
                            && answer.cryptographic_usage_mask.is_some(),
                        || "Check allows Sign on a key that cannot sign".into(),
                    )
                }
                Err(Fail(Outcome::Refused { reason, .. })) => {
                    s.note(format!("Check (Sign) refused with {reason}"));
                    Ok(())
                }
                Err(other) => Err(other),
            }
        },
    );
}

/// Whether the two lists have the same identifiers, in any order.
fn same_ids(found: &[Identifier], expected: &[Identifier]) -> bool {
    found.len() == expected.len() && expected.iter().all(|id| found.contains(id))
}

// --- Register, Get, Export, Import ----------------------------------------------

/// What marks an object as that of another server (docs/transfer.md).
fn alternative_name(value: String) -> Attribute {
    Attribute::AlternativeName(AlternativeName {
        value,
        name_type: AlternativeNameType::UninterpretedTextString.into(),
    })
}

/// Fails unless the object has these attributes as they were given.
fn kept(s: &mut Session, step: &str, id: &Identifier, given: &[Attribute]) -> Checked {
    let tags: Vec<Tag> = given.iter().filter_map(|a| a.tag().known()).collect();
    let found = kit::attributes(s, id, &tags)?;
    let lost: Vec<String> = (given.iter().filter(|a| !found.contains(a)))
        .map(|a| a.tag().to_string())
        .collect();
    ensure(lost.is_empty(), || {
        format!("{step} did not keep {}", lost.join(", "))
    })
}

fn storing(s: &mut Session) {
    // [operations/register/aes-256-symmetric-key]
    // Get gives the same bytes that were registered.
    // It makes 4 checks: Register | Get | Key Block | Key Value.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0).
    // It sends, in KMIP 2.1, for Register:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP,
        "Register",
        "AES-256 symmetric key",
        "Register (Symmetric Key, Raw key block); Get",
        |s| {
            let material = kit::bytes(1, 32);
            let id =
                kit::register_symmetric(s, CryptographicAlgorithm::Aes, &material, cipher_usage())?;
            let got = kit::get_bytes(s, &id)?;
            ensure(got == material, || "Get returned other key material".into())
        },
    );
    s.also(OP, "Get");
    s.also(Area::BaseObject, "Key Block");
    s.also(Area::BaseObject, "Key Value");

    // Cosmian KMS sends Short Unique Identifier as a Text String, which the
    // library rejects; the second variant reads the response accepting it,
    // to check the rest.
    for (variant, tolerant) in [
        (
            "a symmetric key with its attributes, as the library reads it",
            false,
        ),
        (
            "a symmetric key with its attributes, accepting a Text String as Short Unique Identifier",
            true,
        ),
    ] {
        // [operations/export/attributes]
        // Export gives the bytes of the key and its attributes. The second check takes a Short
        // Unique Identifier that comes as text, which KMIP does not say, so that the rest can be
        // read.
        // It makes 2 checks: a symmetric key with its attributes, as the library reads it | a
        // symmetric key with its attributes, accepting a Text String as Short Unique Identifier.
        // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in
        // 2.0, 4.56 in 2.1, 4.62 in 3.0).
        // It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(
            OP,
            "Export",
            variant,
            "Register (AES-256); Activate; Export",
            |s| {
                let material = kit::bytes(2, 32);
                let id = kit::register_symmetric(
                    s,
                    CryptographicAlgorithm::Aes,
                    &material,
                    cipher_usage(),
                )?;
                let exported = if tolerant {
                    kit::export(s, &id, |_| ())?
                } else {
                    s.go("Export", |c| c.export(&id))?
                };
                ensure(exported.object.key_bytes() == Some(&material[..]), || {
                    format!("Export returned {}", kit::describe(&exported.object))
                })?;
                let has = |tag: Tag| exported.attributes.iter().any(|a| a.tag() == tag);
                let missing: Vec<&str> = [
                    Tag::State,
                    Tag::CryptographicAlgorithm,
                    Tag::CryptographicLength,
                    Tag::CryptographicUsageMask,
                    Tag::Name,
                ]
                .into_iter()
                .filter(|tag| !has(*tag))
                .map(Tag::name)
                .collect();
                ensure(missing.is_empty(), || {
                    format!("the exported attributes lack {}", missing.join(", "))
                })
            },
        );
    }

    // [operations/import/what-export-returned-under-a-new]
    // What Export gave can be imported under an identifier that the client chooses: the new object
    // has the same bytes, and is Active as the first.
    // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Export (6.1.18 in 2.0 and 2.1,
    // 6.1.24 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Import"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <State type="Enumeration" value="Active"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ActivationDate type="DateTime" value="$NOW"/>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP,
        "Import",
        "what Export returned, under a new identifier",
        "Register; Export (read accepting a Text String as Short Unique Identifier); Import (new Unique Identifier, the exported object and attributes); Get; Get Attributes",
        |s| {
            let material = kit::bytes(3, 32);
            let id = kit::register_symmetric(s, CryptographicAlgorithm::Aes, &material, cipher_usage())?;
            let exported = kit::export(s, &id, |_| ())?;
            let new_id = s.name();
            // The attributes that describe the object, not the ones that
            // identify the original.
            let attributes: Vec<Attribute> = exported
                .attributes
                .iter()
                .filter(|a| {
                    [
                        Tag::CryptographicAlgorithm,
                        Tag::CryptographicLength,
                        Tag::CryptographicUsageMask,
                        Tag::State,
                        Tag::ActivationDate,
                    ]
                    .into_iter()
                    .any(|tag| a.tag() == tag)
                })
                .cloned()
                .collect();
            let imported = s.go("Import", |c| {
                c.import(new_id.as_str(), exported.object.clone())
                    .with(|request| request.attributes = attributes)
            })?;
            s.track(&imported.unique_identifier);
            ensure(imported.unique_identifier == Identifier::from(new_id.as_str()), || {
                format!(
                    "Import stored the object as {} instead of {new_id}",
                    imported.unique_identifier
                )
            })?;
            let got = kit::get_bytes(s, &imported.unique_identifier)?;
            ensure(got == material, || "Get returned other key material".into())?;
            kit::expect_state(s, &imported.unique_identifier, State::Active)
        },
    );
    // [operations/import/replace-existing]
    // A second Import over the same identifier is refused without Replace Existing, and with it the
    // object has the new bytes.
    // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Import"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <ReplaceExisting type="Boolean" value="true"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP,
        "Import",
        "Replace Existing",
        "Import (new identifier); Import again with Replace Existing and other material; Get",
        |s| {
            let new_id = s.name();
            let attributes =
                || kit::key_attributes(CryptographicAlgorithm::Aes, 256, cipher_usage());
            let key = |seed: u8| {
                ManagedObject::SymmetricKey(KeyBlock::raw(
                    kit::bytes(seed, 32),
                    CryptographicAlgorithm::Aes,
                    256,
                ))
            };
            let first = s.go("Import", |c| {
                c.import(new_id.as_str(), key(4))
                    .with(|request| request.attributes = attributes())
            })?;
            s.track(&first.unique_identifier);
            match s.go("Import again without Replace Existing", |c| {
                c.import(new_id.as_str(), key(5))
                    .with(|request| request.attributes = attributes())
            }) {
                Err(Fail(Outcome::Refused { reason, .. })) => {
                    s.note(format!(
                        "a second Import without Replace Existing: {reason}"
                    ));
                }
                Err(other) => return Err(other),
                Ok(_) => {
                    return Err(Fail::wrong(
                        "Import over an existing identifier without Replace Existing succeeded",
                    ));
                }
            }
            s.go("Import with Replace Existing", |c| {
                c.import(new_id.as_str(), key(5))
                    .replace_existing()
                    .with(|request| request.attributes = attributes())
            })?;
            let got = kit::get_bytes(s, &first.unique_identifier)?;
            ensure(got == kit::bytes(5, 32), || {
                "Get returned the material of the first Import".into()
            })
        },
    );
    // What moving the keys of a server to another needs (docs/transfer.md).
    // [operations/import/a-deactivated-key-of-another-server]
    // The server keeps the State and the dates that the key had in the server it comes from, and
    // its Alternative Name.
    // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
    // 4.67 in 3.0); Alternative Name (4.2).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Import"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <State type="Enumeration" value="Deactivated"/>
    //       <InitialDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
    //       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
    //       <DeactivationDate type="DateTime" value="2020-09-13T12:26:40+00:00"/>
    //       <AlternativeName>
    //         <AlternativeNameValue type="TextString" value="$NAME_1"/>
    //         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
    //       </AlternativeName>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP,
        "Import",
        "a Deactivated key of another server, with its dates",
        "Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation Date; Alternative Name); Get Attributes",
        |s| {
            let new_id = s.name();
            let given = [
                Attribute::State(State::Deactivated.into()),
                Attribute::InitialDate(1_500_000_000),
                Attribute::ActivationDate(1_500_000_100),
                Attribute::DeactivationDate(1_600_000_000),
                alternative_name(s.name()),
            ];
            let key = KeyBlock::raw(kit::bytes(6, 32), CryptographicAlgorithm::Aes, 256);
            let mut attributes =
                kit::key_attributes(CryptographicAlgorithm::Aes, 256, cipher_usage());
            attributes.extend(given.iter().cloned());
            let imported = s.go("Import", |c| {
                c.import(new_id.as_str(), ManagedObject::SymmetricKey(key))
                    .with(|request| request.attributes = attributes)
            })?;
            s.track(&imported.unique_identifier);
            kept(s, "Import", &imported.unique_identifier, &given)
        },
    );
    // [operations/register/a-key-of-another-server-with-its]
    // The server keeps an Activation Date in the past, the Original Creation Date and the
    // Alternative Name, and Locate finds the key by the last one.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Original Creation Date (4.38 in
    // 2.0 and 2.1, 4.43 in 3.0); Alternative Name (4.2).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
    //       <OriginalCreationDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
    //       <AlternativeName>
    //         <AlternativeNameValue type="TextString" value="$NAME_0"/>
    //         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
    //       </AlternativeName>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_1"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP,
        "Register",
        "a key of another server, with its dates and an Alternative Name",
        "Register (AES-256; Activation Date in the past, Original Creation Date, Alternative Name); Get Attributes; Locate (Alternative Name)",
        |s| {
            let mark = alternative_name(s.name());
            let given = [
                Attribute::ActivationDate(1_500_000_100),
                Attribute::OriginalCreationDate(1_500_000_000),
                mark.clone(),
            ];
            let key = KeyBlock::raw(kit::bytes(7, 32), CryptographicAlgorithm::Aes, 256);
            let mut attributes =
                kit::key_attributes(CryptographicAlgorithm::Aes, 256, cipher_usage());
            attributes.extend(given.iter().cloned());
            let id = kit::register(s, ManagedObject::SymmetricKey(key), attributes)?;
            kept(s, "Register", &id, &given)?;
            let found = s.go("Locate", |c| c.locate().attribute(mark))?;
            // Others found with it are the fault of Locate, whose own checks say so.
            ensure(found.unique_identifiers.contains(&id), || {
                format!("Locate did not find [{id}]")
            })
        },
    );
}

// --- Attribute operations --------------------------------------------------------

fn attributes(s: &mut Session) {
    // [operations/get-attributes/named-attributes]
    // The server gives the six attributes that were asked for, with the values of the Create, and
    // no other.
    // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="State"/>
    //     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
    //     <AttributeReference type="Enumeration" value="CryptographicLength"/>
    //     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
    //     <AttributeReference type="Enumeration" value="Name"/>
    //     <AttributeReference type="Enumeration" value="ObjectType"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Get Attributes",
        "named attributes",
        "Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, Cryptographic Usage Mask, Name, Object Type)",
        |s| {
            let name = s.name();
            let id = s
                .go("Create", |c| c.create_aes_key(256, KeyPurpose::Encrypt).unwrap().name(&name))?
                .unique_identifier;
            s.track(&id);
            let wanted = [
                Tag::State,
                Tag::CryptographicAlgorithm,
                Tag::CryptographicLength,
                Tag::CryptographicUsageMask,
                Tag::Name,
                Tag::ObjectType,
            ];
            let found = kit::attributes(s, &id, &wanted)?;
            let expected = [
                Attribute::State(State::PreActive.into()),
                Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
                Attribute::CryptographicLength(256),
                Attribute::CryptographicUsageMask(cipher_usage()),
                Attribute::Name(Name::new(&name)),
                Attribute::ObjectType(ObjectType::SymmetricKey.into()),
            ];
            for attribute in &expected {
                ensure(found.contains(attribute), || {
                    format!("{attribute:?} is not among {found:?}")
                })?;
            }
            ensure(found.len() == expected.len(), || {
                format!("asked for {} attributes, received {}: {found:?}", expected.len(), found.len())
            })
        },
    );
    for (variant, tolerant) in [
        ("all attributes, as the library reads them", false),
        (
            "all attributes, accepting a Text String as Short Unique Identifier",
            true,
        ),
    ] {
        // [operations/get-attributes/all]
        // Asked for no attribute in particular, the server gives them all: the State at least. The
        // second check takes a Short Unique Identifier that comes as text, which KMIP does not say,
        // so that the rest can be read.
        // It makes 2 checks: all attributes, as the library reads them | all attributes, accepting
        // a Text String as Short Unique Identifier.
        // KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier
        // (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
        // It sends, in KMIP 2.1, for all attributes, as the library reads them:
        //   <Operation type="Enumeration" value="GetAttributes"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //   </RequestPayload>
        s.check(
            OP,
            "Get Attributes",
            variant,
            "Create; Get Attributes with no Attribute Reference",
            |s| {
                let id = kit::create_aes(s, 256, cipher_usage())?;
                let found = if tolerant {
                    kit::all_attributes(s, &id)?
                } else {
                    kit::attributes(s, &id, &[])?
                };
                let names: Vec<String> = found.iter().map(|a| a.tag().to_string()).collect();
                s.note(format!("attributes: {}", names.join(", ")));
                let others: Vec<String> = found
                    .iter()
                    .filter_map(|a| match a {
                        Attribute::Other(item) => Some(item.tag.to_string()),
                        _ => None,
                    })
                    .collect();
                if !others.is_empty() {
                    s.note(format!("not KMIP attributes: {}", others.join(", ")));
                }
                ensure(found.iter().any(|a| a.tag() == Tag::State), || {
                    format!("no State among {names:?}")
                })
            },
        );
    }

    // [operations/get-attribute-list/a-symmetric-key]
    // The server says which attributes the key has: those it always has are in the list.
    // KMIP: Get Attribute List (6.1.21 in 2.0 and 2.1, 6.1.27 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributeList"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Get Attribute List",
        "a symmetric key",
        "Create; Get Attribute List",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let list = s.go("Get Attribute List", |c| c.get_attribute_list(&id))?;
            let names: Vec<String> = list
                .attribute_references
                .iter()
                .map(|reference| match reference {
                    AttributeReference::Standard(tag) => tag.to_string(),
                    AttributeReference::Vendor {
                        vendor_identification,
                        attribute_name,
                    } => format!("{vendor_identification}:{attribute_name}"),
                })
                .collect();
            s.note(format!("attributes: {}", names.join(", ")));
            for tag in [Tag::State, Tag::CryptographicAlgorithm, Tag::Name] {
                ensure(
                    list.attribute_references
                        .contains(&AttributeReference::from(tag)),
                    || format!("{} is not in the list {names:?}", tag.name()),
                )?;
            }
            Ok(())
        },
    );

    // [operations/add-attribute/a-single-valued-attribute-not-yet]
    // A Comment that the key did not have is there afterwards.
    // KMIP: Add Attribute (6.1.2); Comment (4.9).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="AddAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Comment type="TextString" value="added by kmipkit"/>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        OP,
        "Add Attribute",
        "a single-valued attribute not yet set",
        "Create; Add Attribute (Comment); Get Attributes (Comment)",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let comment = Attribute::Comment("added by kmipkit".into());
            s.go("Add Attribute", |c| c.add_attribute(&id, comment.clone()))?;
            let found = kit::attribute(s, &id, Tag::Comment)?;
            ensure(found.as_ref() == Some(&comment), || {
                format!("Get Attributes returned {found:?}")
            })
        },
    );
    // [operations/add-attribute/another-instance-of-a-multi-valued]
    // A second Name is there afterwards, beside the first.
    // KMIP: Add Attribute (6.1.2); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="AddAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        OP,
        "Add Attribute",
        "another instance of a multi-valued attribute",
        "Create with a Name; Add Attribute (a second Name); Get Attributes (Name)",
        |s| with_two_names(s).map(|_| ()),
    );

    // [operations/set-attribute/replace-the-value-of-an-attribute]
    // The second value takes the place of the first: the key has one Description.
    // KMIP: Set Attribute (6.1.47 in 2.0, 6.1.51 in 2.1, 6.1.58 in 3.0); Description (4.19 in 2.0
    // and 2.1, 4.22 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SetAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Description type="TextString" value="first"/>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        OP,
        "Set Attribute",
        "replace the value of an attribute",
        "Create; Set Attribute (Description) twice; Get Attributes (Description)",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            s.go("Set Attribute", |c| {
                c.set_attribute(&id, Attribute::Description("first".into()))
            })?;
            let second = Attribute::Description("second".into());
            s.go("Set Attribute", |c| c.set_attribute(&id, second.clone()))?;
            let found = kit::attributes(s, &id, &[Tag::Description])?;
            ensure(found == [second.clone()], || {
                format!("Get Attributes returned {found:?}")
            })
        },
    );

    // [operations/modify-attribute/a-single-valued-attribute]
    // The new Comment takes the place of the one there was.
    // KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Comment (4.9).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ModifyAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <NewAttribute>
    //       <Comment type="TextString" value="after"/>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        OP,
        "Modify Attribute",
        "a single-valued attribute",
        "Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get Attributes",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            s.go("Add Attribute", |c| {
                c.add_attribute(&id, Attribute::Comment("before".into()))
            })?;
            let after = Attribute::Comment("after".into());
            s.go("Modify Attribute", |c| c.modify_attribute(&id, after.clone()))?;
            let found = kit::attributes(s, &id, &[Tag::Comment])?;
            ensure(found == [after.clone()], || {
                format!("Get Attributes returned {found:?}")
            })
        },
    );
    // [operations/modify-attribute/one-instance-of-a-multi-valued]
    // Of two Names, the one given as Current Attribute changes, and the other stays.
    // KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Name (4.32 in 2.0 and
    // 2.1, 4.36 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ModifyAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CurrentAttribute>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </CurrentAttribute>
    //     <NewAttribute>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_1"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </NewAttribute>
    //   </RequestPayload>
    s.check(
        OP,
        "Modify Attribute",
        "one instance of a multi-valued attribute",
        "Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute (Current Attribute: the first Name, New Attribute: a third Name); Get Attributes",
        |s| {
            let (id, first, second) = with_two_names(s)?;
            let third = Attribute::Name(Name::new(s.name()));
            s.go("Modify Attribute", |c| {
                c.modify_attribute(&id, third.clone()).replacing(first)
            })?;
            let found = kit::attributes(s, &id, &[Tag::Name])?;
            ensure(
                found.len() == 2 && found.contains(&second) && found.contains(&third),
                || format!("Get Attributes returned {found:?}, expected {second:?} and {third:?}"),
            )
        },
    );

    // [operations/delete-attribute/by-attribute-reference]
    // The Comment, named by its tag, is no longer there.
    // KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Comment (4.9).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeleteAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="Comment"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Delete Attribute",
        "by Attribute Reference",
        "Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute Reference: Comment); Get Attributes",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let comment = Attribute::Comment("to delete".into());
            s.go("Add Attribute", |c| c.add_attribute(&id, comment.clone()))?;
            let added = kit::attribute(s, &id, Tag::Comment)?;
            ensure(added.as_ref() == Some(&comment), || {
                format!("after Add Attribute, Get Attributes returned {added:?}")
            })?;
            s.go("Delete Attribute", |c| c.delete_attribute(&id, Tag::Comment))?;
            let found = kit::attribute(s, &id, Tag::Comment)?;
            ensure(found.is_none(), || format!("the Comment is still there: {found:?}"))
        },
    );
    // [operations/delete-attribute/by-current-attribute]
    // Of two Names, the one given with its value is no longer there, and the other stays.
    // KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Name (4.32 in 2.0 and 2.1,
    // 4.36 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeleteAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CurrentAttribute>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </CurrentAttribute>
    //   </RequestPayload>
    s.check(
        OP,
        "Delete Attribute",
        "by Current Attribute",
        "Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute (Current Attribute: the second Name); Get Attributes",
        |s| {
            let (id, first, second) = with_two_names(s)?;
            s.go("Delete Attribute", |c| {
                c.delete_attribute(&id, Tag::Name).with(|request| {
                    request.attribute_reference = None;
                    request.current_attribute = Some(second);
                })
            })?;
            let found = kit::attributes(s, &id, &[Tag::Name])?;
            ensure(found == [first], || {
                format!("Get Attributes returned {found:?}")
            })
        },
    );

    // [operations/adjust-attribute/increment-an-interval]
    // A Protection Period of 100 seconds that is incremented by 5 is of 105.
    // KMIP: Adjust Attribute (6.1.3); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="AdjustAttribute"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="ProtectionPeriod"/>
    //     <AdjustmentType type="Enumeration" value="Increment"/>
    //     <AdjustmentValue type="Interval" value="5"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Adjust Attribute",
        "increment an Interval",
        "Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); Get Attributes",
        |s| {
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(256, KeyPurpose::Encrypt).unwrap()
                        .attribute(Attribute::ProtectionPeriod(100))
                })?
                .unique_identifier;
            s.track(&id);
            s.go("Adjust Attribute", |c| {
                c.adjust_attribute(&id, Tag::ProtectionPeriod, AdjustmentType::Increment)
                    .by(AdjustmentValue::Interval(5))
            })?;
            let found = kit::attribute(s, &id, Tag::ProtectionPeriod)?;
            ensure(found == Some(Attribute::ProtectionPeriod(105)), || {
                format!("Get Attributes returned {found:?}")
            })
        },
    );
}

/// *Create* with a *Name* and *Add Attribute* of a second one, read back:
/// the key and both names.
fn with_two_names(s: &mut Session) -> Checked<(Identifier, Attribute, Attribute)> {
    let first = s.name();
    let id = s
        .go("Create", |c| {
            c.create_aes_key(256, KeyPurpose::Encrypt)
                .unwrap()
                .name(&first)
        })?
        .unique_identifier;
    s.track(&id);
    let first = Attribute::Name(Name::new(first));
    let second = Attribute::Name(Name::new(s.name()));
    s.go("Add Attribute", |c| c.add_attribute(&id, second.clone()))?;
    let names = kit::attributes(s, &id, &[Tag::Name])?;
    for name in [&first, &second] {
        ensure(names.contains(name), || {
            format!("{name:?} is not among {names:?}")
        })?;
    }
    Ok((id, first, second))
}

// --- Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, RNG -------

fn cryptography(s: &mut Session) {
    // [operations/encrypt/aes-256-gcm-iv-from-the-server]
    // The server makes the IV, because it is asked for a Random IV, and gives it with the tag:
    // OpenSSL opens the result with the key that was registered.
    // It makes 3 checks: Encrypt | Data | Authenticated Encryption Tag.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
    // and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for Encrypt:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <RandomIV type="Boolean" value="true"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(24 bytes)"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Encrypt",
        "AES-256-GCM, IV from the server",
        "Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL",
        |s| {
            let material = kit::bytes(6, 32);
            let id =
                kit::register_symmetric(s, CryptographicAlgorithm::Aes, &material, cipher_usage())?;
            let plaintext = b"a message for one reader";
            let encrypted = s.go("Encrypt", |c| {
                // Random IV is how a client asks the server for the IV
                // (KMIP 2.1, section 4.16): without it a server may refuse.
                c.encrypt(&id, &plaintext[..])
                    .parameters(gcm().random_iv(true))
            })?;
            let ciphertext = encrypted.data.ok_or_else(|| Fail::wrong("no Data"))?;
            let iv = encrypted
                .iv_counter_nonce
                .ok_or_else(|| Fail::wrong("no IV/Counter/Nonce in the response"))?;
            let tag = encrypted
                .authenticated_encryption_tag
                .ok_or_else(|| Fail::wrong("no Authenticated Encryption Tag in the response"))?;
            kit::is_sealed(&iv, &tag)?;
            let opened = local::open(
                local::aes_gcm(&material),
                &material,
                &iv,
                &[],
                &ciphertext,
                &tag,
            );
            ensure(opened.as_deref().ok() == Some(&plaintext[..]), || {
                "OpenSSL cannot decrypt what the server encrypted".into()
            })
        },
    );
    s.also(Area::BaseObject, "Data");
    s.also(Area::BaseObject, "Authenticated Encryption Tag");
    // [operations/decrypt/aes-256-gcm-encrypted-here]
    // What OpenSSL encrypted with the key that was registered, the server decrypts, with the IV and
    // the tag it is given.
    // KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0
    // and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Decrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(24 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="0827466584A3C2E1001F3E5D"/>
    //     <AuthenticatedEncryptionTag type="ByteString" value="BD6AFF6A56C9BBC5008A06C45B9A0E86"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Decrypt",
        "AES-256-GCM, encrypted here",
        "Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag)",
        |s| {
            let material = kit::bytes(7, 32);
            let id =
                kit::register_symmetric(s, CryptographicAlgorithm::Aes, &material, cipher_usage())?;
            let plaintext = b"a message for one reader";
            let iv = kit::bytes(8, 12);
            let (ciphertext, tag) = local::ok(local::seal(
                local::aes_gcm(&material),
                &material,
                &iv,
                &[],
                plaintext,
            ))?;
            let decrypted = s.go("Decrypt", |c| {
                c.decrypt(&id, ciphertext).parameters(gcm()).iv(iv).tag(tag)
            })?;
            ensure(decrypted.data == Some(plaintext.into()), || {
                "Decrypt returned other data".into()
            })
        },
    );

    // [operations/sign/rsa-2048-rsassa-pss-with-sha-256]
    // OpenSSL verifies the signature with the public key of the pair that the server made.
    // It makes 2 checks: Sign | Signature Data.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16 in
    // 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for Sign:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PSS"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <SaltLength type="Integer" value="32"/>
    //       <MaskGenerator type="Enumeration" value="MGF1"/>
    //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(20 bytes)"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Sign",
        "RSA-2048, RSASSA-PSS with SHA-256",
        "Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; verify here with OpenSSL",
        |s| {
            let (private, public) = kit::key_pair(
                s,
                CryptographicAlgorithm::Rsa,
                Some(2048),
                None,
                CryptographicUsageMask::SIGN,
                CryptographicUsageMask::VERIFY,
            )?;
            let data = b"signed by the server";
            let parameters = kit::padded(
                CryptographicAlgorithm::Rsa,
                Some(PaddingMethod::Pss),
                Some(HashingAlgorithm::Sha256),
            );
            let signed = s.go("Sign", |c| c.sign(&private, &data[..]).parameters(parameters))?;
            let signature = signed.signature_data.ok_or_else(|| Fail::wrong("no Signature Data"))?;
            let spki = kit::public_key_info(s, &public)?;
            let key = local::ok(openssl::pkey::PKey::public_key_from_der(&spki))?;
            let valid = local::ok(local::verify(
                &key,
                Some(HashingAlgorithm::Sha256),
                Some(local::RsaScheme::Pss),
                data,
                &signature,
            ))?;
            ensure(valid, || "OpenSSL does not accept the server's signature".into())
        },
    );
    s.also(Area::BaseObject, "Signature Data");
    // [operations/signature-verify/rsa-2048-rsassa-pss-with-sha-256]
    // A signature made by OpenSSL is Valid for its data, and is not for other data.
    // KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SignatureVerify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PSS"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <SaltLength type="Integer" value="32"/>
    //       <MaskGenerator type="Enumeration" value="MGF1"/>
    //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(20 bytes)"/>
    //     <SignatureData type="ByteString" value="(bytes)"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Signature Verify",
        "RSA-2048, RSASSA-PSS with SHA-256, signed here",
        "Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature Verify (valid, then altered data)",
        |s| {
            let key = local::rsa();
            let spki = local::ok(key.public_key_to_der())?;
            let block = kit::key_block(
                kmipkit::spec::KeyFormatType::X509,
                &spki,
                CryptographicAlgorithm::Rsa,
                2048,
            );
            let public = kit::register(
                s,
                ManagedObject::PublicKey(block),
                kit::key_attributes(CryptographicAlgorithm::Rsa, 2048, CryptographicUsageMask::VERIFY),
            )?;
            kit::activate(s, &public)?;
            let data = b"signed by the client";
            let signature = local::ok(local::sign(
                key,
                Some(HashingAlgorithm::Sha256),
                Some(local::RsaScheme::Pss),
                data,
            ))?;
            let parameters = || {
                kit::padded(
                    CryptographicAlgorithm::Rsa,
                    Some(PaddingMethod::Pss),
                    Some(HashingAlgorithm::Sha256),
                )
            };
            let verified = s.go("Signature Verify", |c| {
                c.signature_verify(&public, &data[..], signature.clone())
                    .parameters(parameters())
            })?;
            ensure(verified.validity_indicator == Some(ValidityIndicator::Valid.into()), || {
                format!("a valid signature gives {:?}", verified.validity_indicator)
            })?;
            expect_invalid(s, "Signature Verify of altered data", |s| {
                Ok(s.go("Signature Verify of altered data", |c| {
                    c.signature_verify(&public, &b"signed by someone else"[..], signature.clone())
                        .parameters(parameters())
                })?
                .validity_indicator)
            })
        },
    );

    // [operations/mac/hmac-sha256]
    // The MAC is the one that OpenSSL computes with the same key.
    // It makes 2 checks: MAC | MAC Data.
    // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
    // It sends, in KMIP 2.1, for MAC:
    //   <Operation type="Enumeration" value="MAC"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(27 bytes)"/>
    //   </RequestPayload>
    s.check(
        OP,
        "MAC",
        "HMAC-SHA256",
        "Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL",
        |s| {
            let material = kit::bytes(9, 32);
            let id = kit::register_symmetric(
                s,
                CryptographicAlgorithm::HmacSha256,
                &material,
                mac_usage(),
            )?;
            let data = b"authenticated by the server";
            let parameters = kit::padded(CryptographicAlgorithm::HmacSha256, None, None);
            let mac = s.go("MAC", |c| c.mac(&id, &data[..]).parameters(parameters))?;
            let expected = local::hmac(HashingAlgorithm::Sha256, &material, data);
            ensure(mac.mac_data == expected, || {
                format!(
                    "MAC Data is {}, OpenSSL computes {}",
                    kit::hex(mac.mac_data.as_deref().unwrap_or_default()),
                    kit::hex(expected.as_deref().unwrap_or_default())
                )
            })
        },
    );
    s.also(Area::BaseObject, "MAC Data");
    // [operations/mac-verify/hmac-sha256-computed-here]
    // A MAC computed by OpenSSL is Valid for its data, and is not for other data.
    // KMIP: MAC Verify (6.1.32 in 2.0, 6.1.33 in 2.1, 6.1.39 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="MACVerify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(27 bytes)"/>
    //     <MACData type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        OP,
        "MAC Verify",
        "HMAC-SHA256, computed here",
        "Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data)",
        |s| {
            let material = kit::bytes(10, 32);
            let id = kit::register_symmetric(
                s,
                CryptographicAlgorithm::HmacSha256,
                &material,
                mac_usage(),
            )?;
            let data = b"authenticated by the client";
            let mac = local::hmac(HashingAlgorithm::Sha256, &material, data).expect("HMAC-SHA256");
            let parameters = || kit::padded(CryptographicAlgorithm::HmacSha256, None, None);
            let verified = s.go("MAC Verify", |c| {
                c.mac_verify(&id, &data[..], mac.clone())
                    .parameters(parameters())
            })?;
            ensure(
                verified.validity_indicator == Some(ValidityIndicator::Valid.into()),
                || format!("a valid MAC gives {:?}", verified.validity_indicator),
            )?;
            expect_invalid(s, "MAC Verify of altered data", |s| {
                Ok(s.go("MAC Verify of altered data", |c| {
                    c.mac_verify(&id, &b"something else"[..], mac.clone())
                        .parameters(parameters())
                })?
                .validity_indicator)
            })
        },
    );

    // [operations/hash/sha-256]
    // The hash is the one that OpenSSL computes.
    // KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Hash"/>
    //   <RequestPayload>
    //     <CryptographicParameters>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="616263"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Hash",
        "SHA-256",
        "Hash (SHA-256); compare with OpenSSL",
        |s| {
            let data = b"abc";
            let parameters = CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
                ..CryptographicParameters::default()
            };
            let hashed = s.go("Hash", |c| c.hash(parameters, &data[..]))?;
            let expected = local::hashed(HashingAlgorithm::Sha256, data).expect("SHA-256");
            ensure(hashed.data == Some(expected.into()), || {
                "the digest is not SHA-256 of the data".into()
            })
        },
    );

    // [operations/rng-retrieve/32-bytes]
    // The server gives 32 random bytes, and others the second time.
    // It makes 2 checks: RNG Retrieve | Data Length.
    // KMIP: RNG Retrieve (6.1.45 in 2.0, 6.1.49 in 2.1, 6.1.56 in 3.0).
    // It sends, in KMIP 2.1, for RNG Retrieve:
    //   <Operation type="Enumeration" value="RNGRetrieve"/>
    //   <RequestPayload>
    //     <DataLength type="Integer" value="32"/>
    //   </RequestPayload>
    s.check(
        OP,
        "RNG Retrieve",
        "32 bytes",
        "RNG Retrieve (Data Length 32), twice",
        |s| {
            let first = s.go("RNG Retrieve", |c| c.rng_retrieve(32))?.data;
            let second = s.go("RNG Retrieve", |c| c.rng_retrieve(32))?.data;
            ensure(first.len() == 32 && second.len() == 32, || {
                format!(
                    "the server returned {} and {} bytes",
                    first.len(),
                    second.len()
                )
            })?;
            ensure(first != second, || {
                "two requests returned the same bytes".into()
            })
        },
    );
    s.also(Area::BaseObject, "Data Length");
    // [operations/rng-seed/32-bytes]
    // The server takes a seed, and says how many of its 32 bytes it used.
    // KMIP: RNG Seed (6.1.46 in 2.0, 6.1.50 in 2.1, 6.1.57 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="RNGSeed"/>
    //   <RequestPayload>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        OP,
        "RNG Seed",
        "32 bytes",
        "RNG Seed (Data: 32 bytes)",
        |s| {
            let seeded = s.go("RNG Seed", |c| c.rng_seed(kit::bytes(11, 32)))?;
            s.note(format!(
                "Data Length in the response: {}",
                seeded.data_length
            ));
            ensure((0..=32).contains(&seeded.data_length), || {
                format!("the server says it used {} of 32 bytes", seeded.data_length)
            })
        },
    );
}

/// Runs a verification that must not say *Valid*: the server may answer
/// *Invalid* or refuse.
pub(super) fn expect_invalid(
    s: &mut Session,
    what: &str,
    verify: impl FnOnce(&mut Session) -> Checked<Option<Enumerated<ValidityIndicator>>>,
) -> Checked {
    match verify(s) {
        Ok(indicator) => ensure(indicator == Some(ValidityIndicator::Invalid.into()), || {
            format!("{what} gives {indicator:?}, expected Invalid")
        }),
        Err(Fail(Outcome::Refused { reason, .. })) => {
            s.note(format!(
                "{what}: refused with {reason} instead of answering Invalid"
            ));
            Ok(())
        }
        Err(other) => Err(other),
    }
}

// --- Derive Key, Re-key, Re-key Key Pair, Create Key Pair -----------------------

fn key_derivation_and_rotation(s: &mut Session) {
    // [operations/create-key-pair/rsa-2048]
    // Get gives a private and a public key, and each has a Link to the other.
    // KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Link (4.31 in 2.0 and 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-private"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-public"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
    s.check(
        OP,
        "Create Key Pair",
        "RSA-2048",
        "Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link)",
        |s| {
            let (private, public) = kit::create_key_pair(
                s,
                CryptographicAlgorithm::Rsa,
                Some(2048),
                None,
                CryptographicUsageMask::SIGN,
                CryptographicUsageMask::VERIFY,
            )?;
            let private_object = kit::get(s, &private)?;
            ensure(
                private_object.object_type() == ObjectType::PrivateKey,
                || format!("the private key is a {}", kit::describe(&private_object)),
            )?;
            let public_object = kit::get(s, &public)?;
            ensure(public_object.object_type() == ObjectType::PublicKey, || {
                format!("the public key is a {}", kit::describe(&public_object))
            })?;
            expect_link(s, &private, LinkType::PublicKeyLink, &public)?;
            expect_link(s, &public, LinkType::PrivateKeyLink, &private)
        },
    );

    // [operations/derive-key/pbkdf2-with-hmac-sha256]
    // The key derived from a password is the one that OpenSSL derives with the same salt and
    // iterations.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeriveKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <DerivationMethod type="Enumeration" value="PBKDF2"/>
    //     <DerivationParameters>
    //       <CryptographicParameters>
    //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       </CryptographicParameters>
    //       <Salt type="ByteString" value="0C2B4A6988A7C6E504234261809FBEDD"/>
    //       <IterationCount type="Integer" value="1000"/>
    //     </DerivationParameters>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP,
        "Derive Key",
        "PBKDF2 with HMAC-SHA256",
        "Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, salt, 1000 iterations, AES-256); Get; compare with OpenSSL",
        |s| {
            let password = b"correct horse battery staple".to_vec();
            let base = register_password(s, &password)?;
            let salt = kit::bytes(12, 16);
            let parameters = DerivationParameters {
                cryptographic_parameters: Some(CryptographicParameters {
                    hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
                    ..CryptographicParameters::default()
                }),
                initialization_vector: None,
                derivation_data: Vec::new(),
                salt: Some(salt.clone()),
                iteration_count: Some(1000),
            };
            let derived = s.go("Derive Key", |c| {
                c.derive_key(ObjectType::SymmetricKey, &base, DerivationMethod::Pbkdf2, parameters)
                    .attribute(Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()))
                    .attribute(Attribute::CryptographicLength(256))
                    .usage(cipher_usage())
            })?;
            s.track(&derived.unique_identifier);
            let key = kit::get_bytes(s, &derived.unique_identifier)?;
            let expected = local::pbkdf2(HashingAlgorithm::Sha256, &password, &salt, 1000, 32);
            ensure(Some(&key) == expected.as_ref(), || {
                "the derived key is not PBKDF2-HMAC-SHA256 of the password".into()
            })
        },
    );

    // [operations/re-key/an-active-aes-key]
    // The new key is another object with other bytes, and is linked to the old one, which stays.
    // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Link (4.31 in 2.0 and 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKey"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Re-key",
        "an Active AES key",
        "Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both",
        |s| {
            let old = kit::active_aes(s, 256, cipher_usage())?;
            // Before Re-key: after it a server may have deactivated the old
            // key, and not let Get read it.
            let old_key = kit::get_bytes(s, &old)?;
            let new = kit::re_key(s, &old, |_| ())?;
            let new_key = kit::get_bytes(s, &new)?;
            let state = kit::state(s, &old)?;
            s.note(format!("State of the old key: {state}"));
            ensure(new_key.len() == 32 && new_key != old_key, || {
                "the new key is not a different 256-bit key".into()
            })?;
            expect_link(s, &new, LinkType::ReplacedObjectLink, &old)?;
            expect_link(s, &old, LinkType::ReplacementObjectLink, &new)
        },
    );
    // [operations/re-key/with-an-offset]
    // With an Offset of an hour the new key is Pre-Active, and its Activation Date is an hour after
    // its Initial Date.
    // KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Activation Date (4.1); Initial
    // Date (4.25 in 2.0 and 2.1, 4.28 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKey"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Offset type="Interval" value="3600"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Re-key",
        "with an Offset",
        "Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, Activation Date)",
        |s| {
            let old = kit::active_aes(s, 256, cipher_usage())?;
            let new = kit::re_key(s, &old, |request| request.offset = Some(3600))?;
            let state = kit::state(s, &new)?;
            s.note(format!("State of the new key: {state}"));
            // Activation Date = Initial Date + Offset, so the key is not
            // active yet (2.1 §6.1.40).
            ensure(state == State::PreActive, || {
                format!(
                    "the new key is {state}; with an Offset in the future it must be Pre-Active"
                )
            })?;
            let dates = kit::attributes(s, &new, &[Tag::InitialDate, Tag::ActivationDate])?;
            let initial = dates.iter().find_map(|date| match date {
                Attribute::InitialDate(date) => Some(*date),
                _ => None,
            });
            let activation = dates.iter().find_map(|date| match date {
                Attribute::ActivationDate(date) => Some(*date),
                _ => None,
            });
            // A few seconds: the server may read its clock twice.
            ensure(
                initial
                    .zip(activation)
                    .is_some_and(|(initial, activation)| (activation - initial - 3600).abs() <= 5),
                || {
                    format!(
                        "Initial Date {initial:?} and Activation Date {activation:?} are not 3600 seconds apart"
                    )
                },
            )
        },
    );

    // [operations/re-key-key-pair/an-active-rsa-2048-pair]
    // Both keys of the new pair are other objects, linked to the old ones.
    // KMIP: Re-key Key Pair (6.1.43 in 2.0, 6.1.47 in 2.1, 6.1.54 in 3.0); Link (4.31 in 2.0 and
    // 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKeyKeyPair"/>
    //   <RequestPayload>
    //     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Re-key Key Pair",
        "an Active RSA-2048 pair",
        "Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old private keys",
        |s| {
            let (private, public) = kit::key_pair(
                s,
                CryptographicAlgorithm::Rsa,
                Some(2048),
                None,
                CryptographicUsageMask::SIGN,
                CryptographicUsageMask::VERIFY,
            )?;
            let new = s.go("Re-key Key Pair", |c| c.re_key_key_pair(&private))?;
            s.track(&new.public_key_unique_identifier);
            s.track(&new.private_key_unique_identifier);
            ensure(new.private_key_unique_identifier != private, || {
                "Re-key Key Pair returned the same private key".into()
            })?;
            ensure(new.public_key_unique_identifier != public, || {
                "Re-key Key Pair returned the same public key".into()
            })?;
            expect_link(
                s,
                &new.private_key_unique_identifier,
                LinkType::PublicKeyLink,
                &new.public_key_unique_identifier,
            )?;
            expect_link(
                s,
                &new.private_key_unique_identifier,
                LinkType::ReplacedObjectLink,
                &private,
            )?;
            expect_link(
                s,
                &private,
                LinkType::ReplacementObjectLink,
                &new.private_key_unique_identifier,
            )
        },
    );
}

/// Registers and activates a password as Secret Data to derive keys from.
pub fn register_password(s: &mut Session, password: &[u8]) -> Checked<Identifier> {
    let bits = (password.len() * 8) as i32;
    let secret = kmipkit::protocol::objects::SecretData {
        secret_data_type: kmipkit::spec::SecretDataType::Password.into(),
        key_block: KeyBlock {
            cryptographic_algorithm: None,
            ..KeyBlock::raw(password, CryptographicAlgorithm::Aes, bits)
        },
    };
    let id = kit::register(
        s,
        ManagedObject::SecretData(secret),
        vec![Attribute::CryptographicUsageMask(
            CryptographicUsageMask::DERIVE_KEY,
        )],
    )?;
    kit::activate(s, &id)?;
    Ok(id)
}

/// The attribute that says `linked` is linked so: 2.x has one *Link* with its
/// type inside; 3.0, an attribute for each type.
pub fn link_attribute(
    version: Version,
    link_type: LinkType,
    linked: &Identifier,
) -> (Tag, Attribute) {
    if version >= Version::V3_0 {
        let linked = Identifier::Reference(linked.to_string());
        match link_type {
            LinkType::CertificateLink => {
                return (Tag::CertificateLink, Attribute::CertificateLink(linked));
            }
            LinkType::PrivateKeyLink => {
                return (Tag::PrivateKeyLink, Attribute::PrivateKeyLink(linked));
            }
            LinkType::PublicKeyLink => {
                return (Tag::PublicKeyLink, Attribute::PublicKeyLink(linked));
            }
            LinkType::Pkcs12CertificateLink => {
                return (
                    Tag::Pkcs12CertificateLink,
                    Attribute::Pkcs12CertificateLink(linked),
                );
            }
            LinkType::Pkcs12PasswordLink => {
                return (
                    Tag::Pkcs12PasswordLink,
                    Attribute::Pkcs12PasswordLink(linked),
                );
            }
            LinkType::ReplacedObjectLink => {
                return (
                    Tag::ReplacedObjectLink,
                    Attribute::ReplacedObjectLink(linked),
                );
            }
            LinkType::ReplacementObjectLink => {
                return (
                    Tag::ReplacementObjectLink,
                    Attribute::ReplacementObjectLink(linked),
                );
            }
            _ => {}
        }
    }
    let link = Link {
        link_type: link_type.into(),
        linked_object: linked.clone(),
    };
    (Tag::Link, Attribute::Link(link))
}

/// Fails unless `from` has a link of `link_type` to `to`.
pub fn expect_link(
    s: &mut Session,
    from: &Identifier,
    link_type: LinkType,
    to: &Identifier,
) -> Checked {
    let (tag, wanted) = link_attribute(s.version(), link_type, to);
    let links = kit::attributes(s, from, &[tag])?;
    ensure(links.contains(&wanted), || {
        format!(
            "{from} has no {} to {to}; its links: {links:?}",
            Enumerated::Known(link_type)
        )
    })
}

// --- Certify, Re-certify, Validate ------------------------------------------------

/// The attributes of a certificate subject, as KMIP 2.x defines them: one
/// attribute each.
fn subject_attributes(common_name: &str) -> Vec<Attribute> {
    vec![
        Attribute::CertificateSubjectCn(common_name.into()),
        Attribute::CertificateSubjectO("KMIPKit interoperability".into()),
        Attribute::CertificateSubjectC("ES".into()),
    ]
}

/// The same subject inside the structure Cosmian KMS reads, *Certificate
/// Attributes*.
fn cosmian_subject(common_name: &str) -> Attribute {
    cosmian::CertificateAttributes {
        subject_cn: common_name.into(),
        subject_o: "KMIPKit interoperability".into(),
        subject_c: "ES".into(),
        ..Default::default()
    }
    .into()
}

/// *Certify* a new RSA public key, self-signed. The subject is given as the
/// attributes KMIP defines, or, the flexible way against Cosmian KMS, in the
/// structure it reads. Returns the certificate, the private and the public
/// key.
pub fn self_signed(
    s: &mut Session,
    common_name: &str,
) -> Checked<(Identifier, Identifier, Identifier)> {
    let subject = if s.flexible() && s.server_is("cosmian") {
        s.note("the subject is in the structure of the vendor");
        vec![cosmian_subject(common_name)]
    } else {
        subject_attributes(common_name)
    };
    certified_with(s, subject)
}

fn certified_with(
    s: &mut Session,
    subject: Vec<Attribute>,
) -> Checked<(Identifier, Identifier, Identifier)> {
    let (private, public) = kit::key_pair(
        s,
        CryptographicAlgorithm::Rsa,
        Some(2048),
        None,
        CryptographicUsageMask::SIGN | CryptographicUsageMask::CERTIFICATE_SIGN,
        CryptographicUsageMask::VERIFY,
    )?;
    let certified = s.go("Certify", |c| {
        let mut call = c
            .certify(&public)
            .attribute(Attribute::CertificateType(CertificateType::X509.into()));
        for attribute in subject {
            call = call.attribute(attribute);
        }
        call
    });
    let certificate = certifying(s, certified)?.unique_identifier;
    s.track(&certificate);
    Ok((certificate, private, public))
}

/// *Basic Constraints* in DER: critical, an authority, with a path length of 0.
const BASIC_CONSTRAINTS: &[u8] = &[
    0x30, 0x12, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x08, 0x30, 0x06, 0x01, 0x01,
    0xFF, 0x02, 0x01, 0x00,
];

/// The certificate that *Certify* of a new public key makes with one of
/// Cosmian's vendor attributes.
fn certified_by_vendor(
    s: &mut Session,
    name: cosmian::Attribute,
    value: impl Into<Value>,
) -> Checked<X509> {
    let common_name = s.name();
    let asked = vec![
        cosmian_subject(&common_name),
        VendorAttribute::new(name, value).into(),
    ];
    let (certificate, _private, _public) = certified_with(s, asked)?;
    get_certificate(s, &certificate)
}

/// A certificate the server issued, for a check that needs one and does not
/// care how it was asked for: [`self_signed`], and if the server refuses to
/// certify a public key from attributes, a PKCS#10 request made here, which
/// the server signs with an authority of its own.
pub fn issued(s: &mut Session, common_name: &str) -> Checked<Identifier> {
    match self_signed(s, common_name) {
        Ok((certificate, _private, _public)) => Ok(certificate),
        Err(Fail(Outcome::Refused { .. })) => {
            let certificate = certify_request(s, common_name)?;
            s.note(
                "the server did not certify a public key from attributes: the certificate \
                 is of a PKCS#10 request, signed by an authority of the server",
            );
            Ok(certificate)
        }
        Err(other) => Err(other),
    }
}

/// *Validate* of one X.509 certificate sent in the request: what the server
/// says of it.
fn validate_value(
    s: &mut Session,
    step: &str,
    der: Vec<u8>,
) -> Checked<Enumerated<ValidityIndicator>> {
    let answer = s.go(step, |c| {
        c.validate().with(|request| {
            request.certificates = vec![Certificate {
                certificate_type: CertificateType::X509.into(),
                certificate_value: der,
            }];
        })
    })?;
    s.note(format!("Validity Indicator: {}", answer.validity_indicator));
    Ok(answer.validity_indicator)
}

/// *Validate* of one certificate of the server: what the server says of it.
fn validate_stored(s: &mut Session, id: &Identifier) -> Checked<Enumerated<ValidityIndicator>> {
    let answer = s.go("Validate", |c| {
        c.validate()
            .with(|request| request.unique_identifiers = vec![id.clone()])
    })?;
    s.note(format!("Validity Indicator: {}", answer.validity_indicator));
    Ok(answer.validity_indicator)
}

/// A certificate with the last byte of its signature changed.
fn altered(mut der: Vec<u8>) -> Vec<u8> {
    *der.last_mut().expect("a certificate") ^= 1;
    der
}

/// Runs a validation that must not say *Valid*: the server may say anything
/// else, or refuse the certificate.
fn expect_not_valid(
    s: &mut Session,
    validate: impl FnOnce(&mut Session) -> Checked<Enumerated<ValidityIndicator>>,
) -> Checked {
    let answer = validate(s);
    // INTEROP 2026-12-16, Cosmian KMS 5.30.0: over HTTPS it closes the
    // connection after it answers Invalid, without saying so. HTTP allows
    // it; what comes next is not what this looks at.
    s.reconnect();
    match answer {
        Ok(indicator) => ensure(indicator != ValidityIndicator::Valid, || {
            "a certificate with its signature altered is Valid".into()
        }),
        Err(Fail(Outcome::Refused { step, reason, .. })) => {
            s.note(format!(
                "the altered certificate: {step} refused with {reason}"
            ));
            Ok(())
        }
        Err(other) => Err(other),
    }
}

/// *Certify* of a PKCS#10 request made here, with nothing else: the server
/// chooses who signs. The certificate.
fn certify_request(s: &mut Session, common_name: &str) -> Checked<Identifier> {
    let request = local::ok(local::certificate_request(local::rsa(), common_name))?;
    let certified = s.go("Certify a certificate request", |c| {
        c.certify("").with(|r| {
            r.unique_identifier = None;
            r.certificate_request_type = Some(CertificateRequestType::Pkcs10.into());
            r.certificate_request_value = Some(request);
        })
    });
    let certificate = certifying(s, certified)?.unique_identifier;
    s.track(&certificate);
    Ok(certificate)
}

/// What a refusal of Certify or Re-certify often means: the server signs
/// with a certificate authority of its own, and has none, or the user may
/// not use it.
const CERTIFY_NEEDS: &str = "Certify and Re-certify sign with a certificate authority of the \
     server: a refusal can mean it has none, or this user may not use it";

/// The result of Certify or Re-certify, with [`CERTIFY_NEEDS`] as a note if
/// the server refused it as not allowed or not supported.
fn certifying<T>(s: &mut Session, result: Checked<T>) -> Checked<T> {
    if let Err(Fail(Outcome::Refused { reason, .. })) = &result
        && (reason == "Permission Denied" || reason.ends_with("Not Supported"))
    {
        s.note(CERTIFY_NEEDS);
    }
    result
}

/// *Get* of a certificate.
pub fn get_certificate(s: &mut Session, id: &Identifier) -> Checked<X509> {
    let object = kit::get(s, id)?;
    let ManagedObject::Certificate(certificate) = &object else {
        return Err(Fail::wrong(format!(
            "Get returned a {}",
            kit::describe(&object)
        )));
    };
    local::ok(X509::from_der(&certificate.certificate_value))
}

/// *Get* of a certificate, which must have the subject the checks ask for
/// with this common name, and this public key.
fn expect_certificate<T: HasPublic>(
    s: &mut Session,
    id: &Identifier,
    common_name: &str,
    key: &PKeyRef<T>,
) -> Checked<X509> {
    let certificate = get_certificate(s, id)?;
    let subject = certificate.subject_name();
    s.note(format!("subject: {subject:?}"));
    for (field, label, expected) in [
        (Nid::COMMONNAME, "CN", common_name),
        (Nid::ORGANIZATIONNAME, "O", "KMIPKit interoperability"),
        (Nid::COUNTRYNAME, "C", "ES"),
    ] {
        let found: Vec<&[u8]> = subject
            .entries_by_nid(field)
            .map(|entry| entry.data().as_slice())
            .collect();
        ensure(found == [expected.as_bytes()], || {
            format!("the {label} of the subject {subject:?} is not {expected}")
        })?;
    }
    ensure(local::ok(certificate.public_key())?.public_eq(key), || {
        "the certificate has another public key".into()
    })?;
    Ok(certificate)
}

/// The same, with the key of a public key of the server.
fn expect_certificate_of(
    s: &mut Session,
    id: &Identifier,
    common_name: &str,
    public: &Identifier,
) -> Checked<X509> {
    let key = public_of(&kit::get_block(s, public, None)?)?;
    expect_certificate(s, id, common_name, &key)
}

fn certificates(s: &mut Session) {
    // [operations/certify/a-public-key-subject-as-kmip]
    // The certificate has the subject that was asked for in the Certificate Attributes and the
    // public key of the pair, and a Link to it.
    // KMIP: Certify (6.1.6); Certificate Attributes (4.6).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Attributes>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    //       <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    //       <CertificateSubjectC type="TextString" value="ES"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP,
        "Certify",
        "a public key, subject as KMIP attributes",
        "Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate Subject CN, O, C); Get of the certificate and of the public key; compare the subject and the key",
        |s| {
            let (_private, public) = kit::key_pair(
                s,
                CryptographicAlgorithm::Rsa,
                Some(2048),
                None,
                CryptographicUsageMask::SIGN | CryptographicUsageMask::CERTIFICATE_SIGN,
                CryptographicUsageMask::VERIFY,
            )?;
            let common_name = s.name();
            let certified = s.go("Certify", |c| {
                let mut call = c
                    .certify(&public)
                    .attribute(Attribute::CertificateType(CertificateType::X509.into()));
                for attribute in subject_attributes(&common_name) {
                    call = call.attribute(attribute);
                }
                call
            });
            let certificate = certifying(s, certified)?.unique_identifier;
            s.track(&certificate);
            expect_certificate_of(s, &certificate, &common_name, &public)?;
            expect_link(s, &certificate, LinkType::PublicKeyLink, &public)?;
            expect_link(s, &public, LinkType::CertificateLink, &certificate)
        },
    );
    // [vendor-cosmian/certify-the-subject-in-its-certificate]
    // Cosmian KMS takes the subject of a certificate in a structure of its own: the certificate has
    // that subject and the public key of the pair.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Attributes>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <TTLV tag="0x540001">
    //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    //         <CertificateSubjectOU type="TextString" value=""/>
    //         <CertificateSubjectEmail type="TextString" value=""/>
    //         <CertificateSubjectC type="TextString" value="ES"/>
    //         <CertificateSubjectST type="TextString" value=""/>
    //         <CertificateSubjectL type="TextString" value=""/>
    //         <CertificateSubjectUID type="TextString" value=""/>
    //         <CertificateSubjectSerialNumber type="TextString" value=""/>
    //         <CertificateSubjectTitle type="TextString" value=""/>
    //         <CertificateSubjectDC type="TextString" value=""/>
    //         <CertificateSubjectDNQualifier type="TextString" value=""/>
    //         <CertificateIssuerCN type="TextString" value=""/>
    //         <CertificateIssuerO type="TextString" value=""/>
    //         <CertificateIssuerOU type="TextString" value=""/>
    //         <CertificateIssuerEmail type="TextString" value=""/>
    //         <CertificateIssuerC type="TextString" value=""/>
    //         <CertificateIssuerST type="TextString" value=""/>
    //         <CertificateIssuerL type="TextString" value=""/>
    //         <CertificateIssuerUID type="TextString" value=""/>
    //         <CertificateIssuerSerialNumber type="TextString" value=""/>
    //         <CertificateIssuerTitle type="TextString" value=""/>
    //         <CertificateIssuerDC type="TextString" value=""/>
    //         <CertificateIssuerDNQualifier type="TextString" value=""/>
    //       </TTLV>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        Area::VendorCosmian,
        "Certify: the subject in its Certificate Attributes",
        "a public key",
        "Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with Cosmian's extension tag); Get of the certificate and of the public key; compare the subject and the key",
        |s| {
            let common_name = s.name();
            let subject = vec![cosmian_subject(&common_name)];
            let (certificate, _private, public) = certified_with(s, subject)?;
            expect_certificate_of(s, &certificate, &common_name, &public)?;
            expect_link(s, &certificate, LinkType::PublicKeyLink, &public)?;
            expect_link(s, &public, LinkType::CertificateLink, &certificate)
        },
    );
    // [vendor-cosmian/vendor-attribute-requested-validity-days]
    // A Vendor Attribute of Cosmian KMS says how many days a certificate lasts: it lasts seven.
    // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Attributes>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <TTLV tag="0x540001">
    //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    //         <CertificateSubjectOU type="TextString" value=""/>
    //         <CertificateSubjectEmail type="TextString" value=""/>
    //         <CertificateSubjectC type="TextString" value="ES"/>
    //         <CertificateSubjectST type="TextString" value=""/>
    //         <CertificateSubjectL type="TextString" value=""/>
    //         <CertificateSubjectUID type="TextString" value=""/>
    //         <CertificateSubjectSerialNumber type="TextString" value=""/>
    //         <CertificateSubjectTitle type="TextString" value=""/>
    //         <CertificateSubjectDC type="TextString" value=""/>
    //         <CertificateSubjectDNQualifier type="TextString" value=""/>
    //         <CertificateIssuerCN type="TextString" value=""/>
    //         <CertificateIssuerO type="TextString" value=""/>
    //         <CertificateIssuerOU type="TextString" value=""/>
    //         <CertificateIssuerEmail type="TextString" value=""/>
    //         <CertificateIssuerC type="TextString" value=""/>
    //         <CertificateIssuerST type="TextString" value=""/>
    //         <CertificateIssuerL type="TextString" value=""/>
    //         <CertificateIssuerUID type="TextString" value=""/>
    //         <CertificateIssuerSerialNumber type="TextString" value=""/>
    //         <CertificateIssuerTitle type="TextString" value=""/>
    //         <CertificateIssuerDC type="TextString" value=""/>
    //         <CertificateIssuerDNQualifier type="TextString" value=""/>
    //       </TTLV>
    //       <Attribute>
    //         <VendorIdentification type="TextString" value="cosmian"/>
    //         <AttributeName type="TextString" value="requested_validity_days"/>
    //         <AttributeValue type="Integer" value="7"/>
    //       </Attribute>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        Area::VendorCosmian,
        "Vendor Attribute: requested_validity_days",
        "7 days",
        "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute); Get of the certificate, which must last 7 days",
        |s| {
            let certificate = certified_by_vendor(s, cosmian::Attribute::RequestedValidityDays, 7)?;
            let lasts = local::ok(certificate.not_before().diff(certificate.not_after()))?;
            ensure(lasts.days == 7, || {
                format!("the certificate lasts {} days", lasts.days)
            })
        },
    );
    // [vendor-cosmian/vendor-attribute-x509-extension]
    // A Vendor Attribute of Cosmian KMS says the extensions of a certificate: it has the Basic
    // Constraints that were asked for.
    // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <Attributes>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <TTLV tag="0x540001">
    //         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    //         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    //         <CertificateSubjectOU type="TextString" value=""/>
    //         <CertificateSubjectEmail type="TextString" value=""/>
    //         <CertificateSubjectC type="TextString" value="ES"/>
    //         <CertificateSubjectST type="TextString" value=""/>
    //         <CertificateSubjectL type="TextString" value=""/>
    //         <CertificateSubjectUID type="TextString" value=""/>
    //         <CertificateSubjectSerialNumber type="TextString" value=""/>
    //         <CertificateSubjectTitle type="TextString" value=""/>
    //         <CertificateSubjectDC type="TextString" value=""/>
    //         <CertificateSubjectDNQualifier type="TextString" value=""/>
    //         <CertificateIssuerCN type="TextString" value=""/>
    //         <CertificateIssuerO type="TextString" value=""/>
    //         <CertificateIssuerOU type="TextString" value=""/>
    //         <CertificateIssuerEmail type="TextString" value=""/>
    //         <CertificateIssuerC type="TextString" value=""/>
    //         <CertificateIssuerST type="TextString" value=""/>
    //         <CertificateIssuerL type="TextString" value=""/>
    //         <CertificateIssuerUID type="TextString" value=""/>
    //         <CertificateIssuerSerialNumber type="TextString" value=""/>
    //         <CertificateIssuerTitle type="TextString" value=""/>
    //         <CertificateIssuerDC type="TextString" value=""/>
    //         <CertificateIssuerDNQualifier type="TextString" value=""/>
    //       </TTLV>
    //       <Attribute>
    //         <VendorIdentification type="TextString" value="cosmian"/>
    //         <AttributeName type="TextString" value="x509-extension"/>
    //         <AttributeValue type="ByteString" value="(52 bytes)"/>
    //       </Attribute>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        Area::VendorCosmian,
        "Vendor Attribute: x509-extension",
        "Basic Constraints",
        "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute, with a Basic Constraints that is critical and has a path length of 0); Get of the certificate, which must have it",
        |s| {
            let asked = b"[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n";
            let certificate =
                certified_by_vendor(s, cosmian::Attribute::X509Extension, asked.to_vec())?;
            let der = local::ok(certificate.to_der())?;
            ensure(der.windows(BASIC_CONSTRAINTS.len()).any(|at| at == BASIC_CONSTRAINTS), || {
                "the certificate does not have the Basic Constraints asked for".into()
            })
        },
    );
    // [operations/certify/a-pkcs-10-certificate-request-signed]
    // The certificate has the subject and the public key of a request made here, and the issuer
    // named by the Link signed it.
    // KMIP: Certify (6.1.6); Link (4.31 in 2.0 and 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
    //     <Attributes>
    //       <Link>
    //         <LinkType type="Enumeration" value="PrivateKeyLink"/>
    //         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //       </Link>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP,
        "Certify",
        "a PKCS#10 certificate request, signed by an issuer on the server",
        "Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate Request Value; Link to the issuer's private key); Get; the subject and the public key are those of the request; verify the signature with the issuer's certificate",
        |s| {
            let issuer_name = s.name();
            let (issuer_certificate, issuer_private, _public) = self_signed(s, &issuer_name)?;
            let common_name = s.name();
            let request = local::ok(local::certificate_request(local::rsa(), &common_name))?;
            let (_, issuer_link) = link_attribute(s.version(), LinkType::PrivateKeyLink, &issuer_private);
            let certified = s.go("Certify a certificate request", |c| {
                c.certify("")
                    .with(|r| {
                        r.unique_identifier = None;
                        r.certificate_request_type = Some(CertificateRequestType::Pkcs10.into());
                        r.certificate_request_value = Some(request);
                    })
                    .attribute(issuer_link)
            });
            let certificate = certifying(s, certified)?.unique_identifier;
            s.track(&certificate);
            let issued = expect_certificate(s, &certificate, &common_name, local::rsa())?;
            let issuer = get_certificate(s, &issuer_certificate)?;
            let issuer_key = local::ok(issuer.public_key())?;
            ensure(local::ok(issued.verify(&issuer_key))?, || {
                "the certificate is not signed by the issuer".into()
            })
        },
    );

    // [operations/certify/a-pkcs-10-certificate-request-signed-2]
    // The certificate has the subject and the public key of a request made here. The server chooses
    // the authority: one that has none refuses.
    // KMIP: Certify (6.1.6).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Certify",
        "a PKCS#10 certificate request, signed by an authority of the server",
        "Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); Get; the subject and the public key are those of the request",
        |s| {
            let common_name = s.name();
            let certificate = certify_request(s, &common_name)?;
            let issued = expect_certificate(s, &certificate, &common_name, local::rsa())?;
            s.note(format!("issuer: {:?}", issued.issuer_name()));
            Ok(())
        },
    );

    // [operations/re-certify/a-certificate-the-server-issued]
    // The new certificate is another one, of the same subject and public key, and is linked to the
    // old one. A server that refuses is asked again with a certificate request.
    // KMIP: Re-certify (6.1.41 in 2.0, 6.1.45 in 2.1, 6.1.52 in 3.0); Link (4.31 in 2.0 and 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReCertify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Re-certify",
        "a certificate the server issued",
        "Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses without one; Get (another certificate with the same subject and public key, or the request's); Get Attributes (Link)",
        |s| {
            let common_name = s.name();
            let certificate = issued(s, &common_name)?;
            let original = get_certificate(s, &certificate)?;
            let mut key = local::ok(original.public_key())?;
            let _ = kit::activate(s, &certificate);
            let mut renewed = s.go("Re-certify", |c| c.re_certify(&certificate));
            // A server that does not keep the request a certificate came
            // from has nothing to renew it with: the request goes again.
            if matches!(renewed, Err(Fail(Outcome::Refused { .. }))) {
                let request = local::ok(local::certificate_request(local::rsa(), &common_name))?;
                let again = s.go("Re-certify with a certificate request", |c| {
                    c.re_certify(&certificate).with(|r| {
                        r.certificate_request_type = Some(CertificateRequestType::Pkcs10.into());
                        r.certificate_request_value = Some(request.clone());
                    })
                });
                if again.is_ok() {
                    s.note("the server renews the certificate with its request sent again");
                    renewed = again;
                    key = local::ok(X509Req::from_der(&request).and_then(|r| r.public_key()))?;
                }
            }
            let renewed = certifying(s, renewed)?.unique_identifier;
            s.track(&renewed);
            ensure(renewed != certificate, || {
                "Re-certify returned the same Unique Identifier".into()
            })?;
            let new = expect_certificate(s, &renewed, &common_name, &key)?;
            ensure(local::ok(new.to_der())? != local::ok(original.to_der())?, || {
                "Re-certify returned the same certificate".into()
            })?;
            expect_link(s, &renewed, LinkType::ReplacedObjectLink, &certificate)?;
            expect_link(s, &certificate, LinkType::ReplacementObjectLink, &renewed)
        },
    );

    // [operations/validate/a-certificate-in-the-request]
    // A good certificate is Valid. The same with its signature altered is not.
    // KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Validate"/>
    //   <RequestPayload>
    //     <Certificate>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <CertificateValue type="ByteString" value="(bytes)"/>
    //     </Certificate>
    //   </RequestPayload>
    s.check(
        OP,
        "Validate",
        "a certificate in the request",
        "Validate (Certificate: self-signed, made here, or else one the server issued); Validate of the same with its signature altered (must not be Valid)",
        |s| {
            let der = local::ok(local::certificate(
                local::ec(Nid::X9_62_PRIME256V1),
                "kmipkit-interop-validate",
            ))?;
            if validate_value(s, "Validate", der.clone())? == ValidityIndicator::Valid {
                return expect_not_valid(s, |s| {
                    validate_value(s, "Validate of an altered certificate", altered(der))
                });
            }
            // Whom a server trusts is its policy (6.1.57 of KMIP 2.1), and
            // nothing makes it trust a certificate no authority it knows
            // signed: one it issued, sent back by value, it has to.
            s.note(
                "the server does not hold valid a self-signed certificate it does not know, \
                 which KMIP leaves to its policy: the certificate sent is one the server \
                 issued, read with Get",
            );
            let common_name = s.name();
            let certificate = issued(s, &common_name)?;
            let der = local::ok(get_certificate(s, &certificate)?.to_der())?;
            let indicator =
                validate_value(s, "Validate a certificate the server issued", der.clone())?;
            ensure(indicator == ValidityIndicator::Valid, || {
                format!("a certificate the server issued, sent in the request, is {indicator}")
            })?;
            expect_not_valid(s, |s| {
                validate_value(s, "Validate of an altered certificate", altered(der))
            })
        },
    );
    // [operations/validate/a-certificate-on-the-server]
    // A certificate that the server issued is Valid by its identifier. The same with its signature
    // altered, registered, is not.
    // KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Validate"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Validate",
        "a certificate on the server",
        "Certify; Validate (Unique Identifier); Get; Register the certificate with its signature altered; Validate (its Unique Identifier; must not be Valid)",
        |s| {
            let common_name = s.name();
            let certificate = issued(s, &common_name)?;
            let indicator = validate_stored(s, &certificate)?;
            ensure(indicator == ValidityIndicator::Valid, || {
                format!("a certificate the server issued is {indicator}")
            })?;
            let der = altered(local::ok(get_certificate(s, &certificate)?.to_der())?);
            let object = ManagedObject::Certificate(Certificate {
                certificate_type: CertificateType::X509.into(),
                certificate_value: der,
            });
            expect_not_valid(s, |s| {
                let id = kit::register(s, object, Vec::new())?;
                validate_stored(s, &id)
            })
        },
    );
}

// --- Create Split Key, Join Split Key ----------------------------------------------

fn split_keys(s: &mut Session) {
    for (method, label) in [
        (SplitKeyMethod::Xor, "XOR"),
        (
            SplitKeyMethod::PolynomialSharingGf2_8,
            "Polynomial Sharing GF(2^8)",
        ),
        (
            SplitKeyMethod::PolynomialSharingGf2_16,
            "Polynomial Sharing GF(2^16)",
        ),
        (
            SplitKeyMethod::PolynomialSharingPrimeField,
            "Polynomial Sharing Prime Field",
        ),
    ] {
        // XOR needs every part.
        let (parts, threshold) = if method == SplitKeyMethod::Xor {
            (3, 3)
        } else {
            (5, 3)
        };
        // [operations/create-split-key/new-key]
        // The server makes a key and gives an identifier for each part: every one is a Split Key.
        // It makes 4 checks: a new key, XOR | a new key, Polynomial Sharing GF(2^8) | a new key,
        // Polynomial Sharing GF(2^16) | a new key, Polynomial Sharing Prime Field.
        // KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0 and
        // 2.1, 2.2.8 in 3.0).
        // It sends, in KMIP 2.1, for a new key, XOR (in the others change SplitKeyMethod,
        // SplitKeyParts):
        //   <Operation type="Enumeration" value="CreateSplitKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SplitKey"/>
        //     <SplitKeyParts type="Integer" value="3"/>
        //     <SplitKeyThreshold type="Integer" value="3"/>
        //     <SplitKeyMethod type="Enumeration" value="XOR"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            OP,
            "Create Split Key",
            &format!("a new key, {label}"),
            &format!("Create Split Key ({parts} parts, threshold {threshold}, {label}, AES-256); Get Attributes (Object Type) of each part"),
            |s| {
                let ids = create_split_key(s, method, parts, threshold, None)?;
                for (index, id) in ids.iter().enumerate() {
                    let found = kit::attribute(s, id, Tag::ObjectType)?;
                    ensure(
                        found == Some(Attribute::ObjectType(ObjectType::SplitKey.into())),
                        || format!("the Object Type of part {} is {found:?}", index + 1),
                    )?;
                }
                Ok(())
            },
        );
        if method == SplitKeyMethod::Xor {
            // [operations/create-split-key/an-existing-key-xor]
            // The server splits a key that it has, and gives an identifier for each part: every one
            // is a Split Key.
            // KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0
            // and 2.1, 2.2.8 in 3.0).
            // It sends, in KMIP 2.1:
            //   <Operation type="Enumeration" value="CreateSplitKey"/>
            //   <RequestPayload>
            //     <ObjectType type="Enumeration" value="SplitKey"/>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <SplitKeyParts type="Integer" value="3"/>
            //     <SplitKeyThreshold type="Integer" value="3"/>
            //     <SplitKeyMethod type="Enumeration" value="XOR"/>
            //     <Attributes>
            //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            //       <CryptographicLength type="Integer" value="256"/>
            //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            //     </Attributes>
            //   </RequestPayload>
            s.check(
                OP,
                "Create Split Key",
                "an existing key, XOR",
                "Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, XOR); Get Attributes of each part (Object Type)",
                |s| {
                    let original = kit::create_aes(s, 256, cipher_usage())?;
                    let ids = create_split_key(s, method, parts, threshold, Some(&original))?;
                    for (index, id) in ids.iter().enumerate() {
                        let found = kit::attribute(s, id, Tag::ObjectType)?;
                        ensure(
                            found == Some(Attribute::ObjectType(ObjectType::SplitKey.into())),
                            || format!("the Object Type of part {} is {found:?}", index + 1),
                        )?;
                    }
                    Ok(())
                },
            );
            // [managed-objects/split-key/get-a-part-that-create-split-key]
            // Get of each part gives a Split Key, and their Key Part Identifiers are 1, 2 and 3.
            // KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Get (6.1.19 in 2.0 and 2.1,
            // 6.1.25 in 3.0).
            // It sends, in KMIP 2.1:
            //   <Operation type="Enumeration" value="Get"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //   </RequestPayload>
            s.check(
                Area::ObjectType,
                "Split Key",
                "Get a part that Create Split Key made",
                "Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part",
                |s| {
                    let original = kit::create_aes(s, 256, cipher_usage())?;
                    let ids = create_split_key(s, method, parts, threshold, Some(&original))?;
                    let mut numbers = Vec::new();
                    for (index, id) in ids.iter().enumerate() {
                        let object = kit::get(s, id)?;
                        let ManagedObject::SplitKey(split) = &object else {
                            return Err(Fail::wrong(format!(
                                "part {} is a {}",
                                index + 1,
                                kit::describe(&object)
                            )));
                        };
                        ensure(
                            split.split_key_parts == parts
                                && split.split_key_threshold == threshold
                                && split.split_key_method == method,
                            || {
                                format!(
                                    "part {} says {} parts, threshold {}, {}",
                                    index + 1,
                                    split.split_key_parts,
                                    split.split_key_threshold,
                                    split.split_key_method
                                )
                            },
                        )?;
                        numbers.push(split.key_part_identifier);
                    }
                    numbers.sort_unstable();
                    ensure(numbers == [1, 2, 3], || {
                        format!("the Key Part Identifiers are {numbers:?}")
                    })
                },
            );
        }
        // [operations/join-split-key/threshold]
        // As many parts as the threshold says make the key that was split, with the same bytes.
        // It makes 4 checks: the threshold of the parts of an existing key, XOR | the threshold of
        // the parts of an existing key, Polynomial Sharing GF(2^8) | the threshold of the parts of
        // an existing key, Polynomial Sharing GF(2^16) | the threshold of the parts of an existing
        // key, Polynomial Sharing Prime Field.
        // KMIP: Join Split Key (6.1.26 in 2.0, 6.1.27 in 2.1, 6.1.33 in 3.0).
        // It sends, in KMIP 2.1, for the threshold of the parts of an existing key, XOR:
        //   <Operation type="Enumeration" value="JoinSplitKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_2"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            OP,
            "Join Split Key",
            &format!("the threshold of the parts of an existing key, {label}"),
            &format!("Register (AES-256); Create Split Key (of that key, {parts} parts, threshold {threshold}, {label}); Join Split Key ({threshold} parts); Get; compare"),
            |s| {
                let material = kit::bytes(13, 32);
                let original =
                    kit::register_symmetric(s, CryptographicAlgorithm::Aes, &material, cipher_usage())?;
                let ids = create_split_key(s, method, parts, threshold, Some(&original))?;
                let chosen: Vec<Identifier> = ids.iter().rev().take(threshold as usize).cloned().collect();
                let joined = s
                    .go("Join Split Key", |c| {
                        c.join_split_key(ObjectType::SymmetricKey, chosen)
                            .attribute(Attribute::CryptographicAlgorithm(
                                CryptographicAlgorithm::Aes.into(),
                            ))
                            .attribute(Attribute::CryptographicLength(256))
                            .attribute(Attribute::CryptographicUsageMask(cipher_usage()))
                    })?
                    .unique_identifier;
                s.track(&joined);
                let key = kit::get_bytes(s, &joined)?;
                ensure(key == material, || {
                    "the joined key is not the key that was split".into()
                })
            },
        );
    }
}

fn create_split_key(
    s: &mut Session,
    method: SplitKeyMethod,
    parts: i32,
    threshold: i32,
    of: Option<&Identifier>,
) -> Checked<Vec<Identifier>> {
    // No Name: it would be one Name on every part, which a server may
    // refuse as not unique.
    let created = s.go("Create Split Key", |c| {
        let call = c
            .create_split_key(parts, threshold, method)
            .attribute(Attribute::CryptographicAlgorithm(
                CryptographicAlgorithm::Aes.into(),
            ))
            .attribute(Attribute::CryptographicLength(256))
            .attribute(Attribute::CryptographicUsageMask(cipher_usage()));
        match of {
            Some(id) => call.of(id),
            None => call,
        }
    })?;
    for id in &created.unique_identifiers {
        s.track(id);
    }
    let ids = created.unique_identifiers;
    ensure(
        ids.len() == parts as usize && (1..ids.len()).all(|i| !ids[..i].contains(&ids[i])),
        || format!("the server returned {ids:?} for {parts} parts"),
    )?;
    Ok(ids)
}

// --- Login, Logout, constraints, defaults -------------------------------------------

/// What a check that changes the settings of the whole server needs: nobody
/// runs it by accident where there are other clients.
pub(super) const OF_THE_SERVER: &[&str] = &["--server-settings"];

/// Runs `body`, which changes a setting of the whole server, and leaves the
/// server with the one it had, whatever happened in between.
///
/// It is read and compared the standard way, always: the flexible one reads an
/// answer without what it does not understand, and that would be put back
/// without it. What cannot be read cannot be put back, and then nothing is
/// changed. It is put back on a connection of its own, since the one of the
/// check may be what failed.
fn keeping<K: PartialEq, T>(
    s: &mut Session,
    what: &str,
    read: impl Fn(&mut Client) -> Result<Option<K>, Error>,
    write: impl Fn(&mut Client, &Option<K>) -> Result<(), Error>,
    body: impl FnOnce(&mut Session) -> Checked<T>,
) -> Checked<T> {
    let had = s
        .another_client(Way::Standard)
        .and_then(|mut c| read(&mut c));
    let had = had.map_err(|error| {
        let Fail(outcome) = Session::fail(&format!("read the {what}"), error);
        match outcome {
            Outcome::NotInVersion(_) => Fail(outcome),
            _ => Fail(Outcome::NotRun(format!(
                "the {what} of the server cannot be read, so they could not be put back ({outcome})"
            ))),
        }
    })?;
    let done = body(s);
    let mut left = String::new();
    // The second time, in case the server takes only that.
    for way in [Way::Standard, Way::Flexible] {
        let back = s.another_client(way).and_then(|mut c| write(&mut c, &had));
        let now = s
            .another_client(Way::Standard)
            .and_then(|mut c| read(&mut c));
        match (back, now) {
            (_, Ok(now)) if now == had => return done,
            (Err(error), _) | (_, Err(error)) => left = error.to_string(),
            _ => left = "the server says others".into(),
        }
    }
    // Said even if the body failed: somebody has to look at the server.
    s.left_behind
        .push(format!("the {what} of before, not put back ({left})"));
    done.and(Err(Fail::wrong(format!(
        "the {what} of before were not put back: {left}"
    ))))
}

/// [`keeping`] the constraints. With none, they are taken away as the test cases
/// TC-MD-22 to 24 do (no Constraints) and, if a server refuses that, with an
/// empty Constraints (2.1 Table 325 has the field REQUIRED).
pub(super) fn keeping_constraints<T>(
    s: &mut Session,
    body: impl FnOnce(&mut Session) -> Checked<T>,
) -> Checked<T> {
    keeping(
        s,
        "constraints",
        settings::constraints,
        |c, had| {
            let set = c.set_constraints(had.clone()).send();
            let set = match had {
                None => set.or_else(|_| c.set_constraints(Some(Constraints::default())).send()),
                Some(_) => set,
            };
            set.map(|_| ())
        },
        body,
    )
}

/// [`keeping`] the defaults, which *Query* says.
pub(super) fn keeping_defaults<T>(
    s: &mut Session,
    body: impl FnOnce(&mut Session) -> Checked<T>,
) -> Checked<T> {
    keeping(
        s,
        "defaults",
        settings::defaults,
        |c, had| c.set_defaults(had.clone()).send().map(|_| ()),
        body,
    )
}

/// *Create* on a new connection whose requests carry `ticket` and not the
/// credential of the run, if it has one.
fn create_with_ticket(s: &mut Session, ticket: Option<Ticket>) -> Checked {
    s.reach(Reach {
        no_credential: true,
        ..Reach::default()
    });
    let result = match ticket {
        Some(ticket) => s.with_credential(Credential::Ticket(ticket)),
        None => Ok(()),
    }
    .and_then(|()| kit::create_aes(s, 256, cipher_usage()));
    s.reach(Reach::default());
    result.map(|_| ())
}

fn sessions(s: &mut Session) {
    // [operations/login/a-ticket-that-authenticates-later]
    // A Create with the Ticket of the Login as its only Credential is done.
    // It makes 2 checks: Login | Credential.
    // KMIP: Login (6.1.29 in 2.0, 6.1.30 in 2.1, 6.1.36 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
    // 7.40 in 3.0).
    // It sends, in KMIP 2.1, for Login:
    //   <Operation type="Enumeration" value="Login"/>
    //   <RequestPayload>
    //     <LeaseTime type="Interval" value="60"/>
    //     <RequestCount type="Integer" value="5"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Login",
        "a ticket that authenticates later requests",
        "Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, Request Count 5); Create with the Ticket as the only Credential",
        |s| {
            if create_with_ticket(s, None).is_ok() {
                s.note(
                    "the server also does it without a Credential (it knows the client by its \
                     TLS certificate, or asks for none): that it reads the ticket is not proved",
                );
            }
            let ticket = s
                .go("Login", |c| {
                    c.login()
                        .lease_time(LeaseTime::Interval(60))
                        .request_count(5)
                })?
                .ticket;
            s.note(format!("ticket of {} bytes", ticket.ticket_value.len()));
            let result = create_with_ticket(s, Some(ticket.clone()));
            let _ = s.go("Logout", |c| c.logout(ticket));
            result
        },
    );
    s.also(Area::BaseObject, "Credential");
    // [operations/logout/the-ticket-stops-working]
    // After the Logout, a Create with the same Ticket is refused.
    // KMIP: Logout (6.1.30 in 2.0, 6.1.31 in 2.1, 6.1.37 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
    // 7.40 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Logout"/>
    //   <RequestPayload>
    //     <Ticket>
    //       <TicketType type="Enumeration" value="Login"/>
    //       <TicketValue type="ByteString" value="(32 bytes)"/>
    //     </Ticket>
    //   </RequestPayload>
    s.check(
        OP,
        "Logout",
        "the ticket stops working",
        "Login; Create with the Ticket as the only Credential; Logout (Ticket); the same Create (must fail)",
        |s| {
            let ticket = s.go("Login", |c| c.login())?.ticket;
            create_with_ticket(s, Some(ticket.clone()))?;
            s.go("Logout", |c| c.logout(ticket.clone()))?;
            match create_with_ticket(s, Some(ticket)) {
                Err(Fail(Outcome::Refused { reason, .. })) => {
                    s.note(format!("after Logout the ticket is refused with {reason}"));
                    Ok(())
                }
                Err(other) => Err(other),
                Ok(_) => Err(Fail::wrong("the ticket still works after Logout")),
            }
        },
    );
    // [operations/delegated-login/rights-over-one-operation]
    // The server gives a Ticket for somebody else, with the right to one operation.
    // KMIP: Delegated Login (6.1.12 in 2.0 and 2.1, 6.1.17 in 3.0); Rights (7.29 in 2.0, 7.35 in
    // 2.1, 7.36 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DelegatedLogin"/>
    //   <RequestPayload>
    //     <Rights>
    //       <Right>
    //         <Operations>
    //           <Operation type="Enumeration" value="Get"/>
    //         </Operations>
    //       </Right>
    //     </Rights>
    //   </RequestPayload>
    s.check(
        OP,
        "Delegated Login",
        "rights over one operation",
        "Delegated Login (Rights: Operations [Get])",
        |s| {
            let rights = Rights {
                rights: vec![Right {
                    usage_limits: None,
                    operations: Some(kmipkit::protocol::operations::Operations {
                        operations: vec![kmipkit::spec::Operation::Get.into()],
                    }),
                    objects: None,
                    object_groups: None,
                }],
            };
            s.go("Delegated Login", |c| c.delegated_login(rights))
                .map(|_| ())
        },
    );

    // [operations/set-constraints/a-constraint-every-object-of-this]
    // The server gives back the constraint that was set, and after the check has those of before.
    // Only with --server-settings: it changes what every client gets.
    // KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Get Constraints (6.1.22 in 2.1, 6.1.28
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SetConstraints"/>
    //   <RequestPayload>
    //     <Constraints>
    //       <Constraint>
    //         <ObjectTypes>
    //           <ObjectType type="Enumeration" value="Certificate"/>
    //           <ObjectType type="Enumeration" value="SymmetricKey"/>
    //           <ObjectType type="Enumeration" value="PublicKey"/>
    //           <ObjectType type="Enumeration" value="PrivateKey"/>
    //           <ObjectType type="Enumeration" value="SplitKey"/>
    //           <ObjectType type="Enumeration" value="SecretData"/>
    //           <ObjectType type="Enumeration" value="OpaqueObject"/>
    //           <ObjectType type="Enumeration" value="PGPKey"/>
    //           <ObjectType type="Enumeration" value="CertificateRequest"/>
    //         </ObjectTypes>
    //       </Constraint>
    //     </Constraints>
    //   </RequestPayload>
    s.check_if(
        OP,
        "Set Constraints",
        "a constraint every object of this suite satisfies, then those of before",
        "Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; Set Constraints (those of before, none or else empty); Get Constraints",
        OF_THE_SERVER,
        |s| {
            let constraints = Constraints {
                constraints: vec![Constraint {
                    object_types: Some(ObjectTypes {
                        object_types: [
                            ObjectType::Certificate,
                            ObjectType::SymmetricKey,
                            ObjectType::PublicKey,
                            ObjectType::PrivateKey,
                            ObjectType::SplitKey,
                            ObjectType::SecretData,
                            ObjectType::OpaqueObject,
                            ObjectType::PgpKey,
                            ObjectType::CertificateRequest,
                        ]
                        .map(Into::into)
                        .to_vec(),
                    }),
                    object_groups: None,
                    attributes: None,
                }],
            };
            let set = keeping_constraints(s, |s| {
                s.go("Set Constraints", |c| c.set_constraints(Some(constraints.clone())))?;
                s.go("Get Constraints", |c| c.get_constraints())
            })?;
            ensure(set.constraints.as_ref() == Some(&constraints), || {
                format!("Get Constraints returned {:?}", set.constraints)
            })
        },
    );
    // [operations/get-constraints/with-no-constraints-set]
    // The server answers, with its constraints or with none.
    // KMIP: Get Constraints (6.1.22 in 2.1, 6.1.28 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetConstraints"/>
    //   <RequestPayload/>
    s.check(
        OP,
        "Get Constraints",
        "with no constraints set by the client",
        "Get Constraints",
        |s| {
            // KMIP 3.0, 6.1.28: the constraints being applied, which may be
            // the server's own: any it says.
            let answer = s.go("Get Constraints", |c| c.get_constraints())?;
            if let Some(constraints) = &answer.constraints {
                s.note(format!(
                    "{} constraints of the server",
                    constraints.constraints.len()
                ));
            }
            Ok(())
        },
    );

    // [operations/set-defaults/a-default-cryptographic-length]
    // The server takes a default length for the symmetric keys, and after the check has the
    // defaults of before. Only with --server-settings: it changes what every client gets.
    // KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Defaults Information (7.7 in 2.0, 7.11 in
    // 2.1, 7.12 in 3.0).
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
        OP,
        "Set Defaults",
        "a default Cryptographic Length for symmetric keys",
        "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, Cryptographic Length 256); Set Defaults (those of before, or none); Query (Query Defaults Information)",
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
            keeping_defaults(s, |s| {
                s.go("Set Defaults", |c| c.set_defaults(Some(defaults)))
            })
            .map(|_| ())
        },
    );
}

// --- Operations the server is expected to refuse --------------------------------------

fn unsupported(s: &mut Session) {
    // [operations/archive/a-key]
    // The server takes a key to its archive.
    // KMIP: Archive (6.1.4).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Archive"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(OP, "Archive", "a key", "Create; Archive", |s| {
        let id = kit::create_aes(s, 256, cipher_usage())?;
        s.go("Archive", |c| c.archive(&id)).map(|_| ())
    });
    // Recover is for an object that is archived (KMIP 2.1, section 6.1.42):
    // of one that is not, a server may say it has nothing to recover.
    // [operations/recover/a-key]
    // A key that was archived can be read again after it.
    // KMIP: Recover (6.1.38 in 2.0, 6.1.42 in 2.1, 6.1.49 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Recover"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Recover",
        "a key",
        "Create; Archive; Recover; Get",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            s.go("Archive", |c| c.archive(&id))?;
            s.go("Recover", |c| c.recover(&id))?;
            kit::get(s, &id).map(|_| ())
        },
    );
    // [operations/obtain-lease/a-key]
    // The server says for how long the client may keep the key.
    // KMIP: Obtain Lease (6.1.34 in 2.0, 6.1.35 in 2.1, 6.1.42 in 3.0); Lease Time (4.30 in 2.0 and
    // 2.1, 4.34 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ObtainLease"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(OP, "Obtain Lease", "a key", "Create; Obtain Lease", |s| {
        let id = kit::create_aes(s, 256, cipher_usage())?;
        s.go("Obtain Lease", |c| c.obtain_lease(&id)).map(|_| ())
    });
    // [operations/get-usage-allocation/a-key-with-usage-limits]
    // The server lets the client use ten of the thousand objects that the key may protect.
    // KMIP: Get Usage Allocation (6.1.22 in 2.0, 6.1.23 in 2.1, 6.1.29 in 3.0); Usage Limits (4.52
    // in 2.0, 4.59 in 2.1, 4.69 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetUsageAllocation"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <UsageLimitsCount type="LongInteger" value="10"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Get Usage Allocation",
        "a key with Usage Limits",
        "Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10)",
        |s| {
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(256, KeyPurpose::Encrypt)
                        .unwrap()
                        .attribute(Attribute::UsageLimits(UsageLimits {
                            total: 1000,
                            count: None,
                            unit: UsageLimitsUnit::Object.into(),
                        }))
                })?
                .unique_identifier;
            s.track(&id);
            // An allocation is of the use of the key, and a key is used
            // once it is Active: a server may refuse it before.
            kit::activate(s, &id)?;
            s.go("Get Usage Allocation", |c| c.get_usage_allocation(&id, 10))
                .map(|_| ())
        },
    );
    // [operations/cancel/an-unknown-asynchronous-correlation]
    // The server answers, or says that the value is not one of its own: both pass, because nobody
    // made that request.
    // KMIP: Cancel (6.1.5).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Cancel"/>
    //   <RequestPayload>
    //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Cancel",
        "an unknown Asynchronous Correlation Value",
        "Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own",
        |s| {
            let answer = s.go("Cancel", |c| c.cancel(kit::bytes(14, 8)));
            unknown_value(s, answer)
        },
    );
    // [operations/poll/an-unknown-asynchronous-correlation]
    // The server answers, or says that the value is not one of its own: both pass, because nobody
    // made that request.
    // KMIP: Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Poll"/>
    //   <RequestPayload>
    //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Poll",
        "an unknown Asynchronous Correlation Value",
        "Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own",
        |s| {
            let answer = s.go("Poll", |c| c.poll(kit::bytes(14, 8)));
            unknown_value(s, answer)
        },
    );
    // [operations/process/an-unknown-asynchronous-correlation]
    // The server answers, or says that the value is not one of its own: both pass, because nobody
    // made that request.
    // KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Process"/>
    //   <RequestPayload>
    //     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Process",
        "an unknown Asynchronous Correlation Value",
        "Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value is not one of its own",
        |s| {
            let answer = s.go("Process", |c| c.process(kit::bytes(14, 8)));
            unknown_value(s, answer)
        },
    );
    // [operations/query-asynchronous-requests/all-requests]
    // The server says which asynchronous requests it has, or that it has none.
    // KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="QueryAsynchronousRequests"/>
    //   <RequestPayload/>
    s.check(
        OP,
        "Query Asynchronous Requests",
        "all requests",
        "Query Asynchronous Requests with no filter",
        |s| {
            s.go("Query Asynchronous Requests", |c| {
                c.query_asynchronous_requests()
            })
            .map(|_| ())
        },
    );
    // [operations/notify/sent-by-the-client]
    // Notify is a request of a server. The check says what this one does when a client sends it.
    // KMIP: Notify (6.2.2).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Notify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="kmipkit-interop-notify"/>
    //     <Attributes>
    //       <State type="Enumeration" value="Active"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        OP,
        "Notify",
        "sent by the client",
        "Notify (Unique Identifier, Attributes: State) as a client request",
        |s| {
            let request = NotifyRequest {
                unique_identifier: "kmipkit-interop-notify".into(),
                attributes: Some(vec![Attribute::State(State::Active.into())]),
                deleted_attributes: Vec::new(),
            };
            s.send("Notify", &request).map(|_| ())
        },
    );
    // [operations/put/sent-by-the-client]
    // Put is a request of a server. The check says what this one does when a client sends it.
    // KMIP: Put (6.2.3).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Put"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="kmipkit-interop-put"/>
    //     <PutFunction type="Enumeration" value="New"/>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="0F2E4D6C8BAAC9E80726456483A2C1E0"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="128"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        OP,
        "Put",
        "sent by the client",
        "Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request",
        |s| {
            let request = PutRequest {
                unique_identifier: "kmipkit-interop-put".into(),
                put_function: PutFunction::New.into(),
                replaced_unique_identifier: None,
                object: ManagedObject::SymmetricKey(KeyBlock::raw(
                    kit::bytes(15, 16),
                    CryptographicAlgorithm::Aes,
                    128,
                )),
                attributes: None,
            };
            s.send("Put", &request).map(|_| ())
        },
    );
    // [operations/set-endpoint-role/the-client-asks-to-be-the-server]
    // The server agrees to change places with the client in this connection, so that it can send
    // requests.
    // KMIP: Set Endpoint Role (6.1.48 in 2.0, 6.1.54 in 2.1, 6.1.61 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SetEndpointRole"/>
    //   <RequestPayload>
    //     <EndpointRole type="Enumeration" value="Server"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Set Endpoint Role",
        "the client asks to be the server",
        "Set Endpoint Role (Server)",
        |s| {
            let result = s.go("Set Endpoint Role", |c| {
                c.set_endpoint_role(EndpointRole::Server)
            });
            // If the server agreed, the connection is now the other way
            // round.
            s.reconnect();
            result.map(|_| ())
        },
    );
    // [operations/pkcs-11/c-initialize]
    // The server does a function of PKCS#11 that it is sent, C_Initialize, and gives its return
    // code.
    // KMIP: PKCS#11 (6.1.35 in 2.0, 6.1.37 in 2.1, 6.1.44 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="PKCS_11"/>
    //   <RequestPayload>
    //     <PKCS_11Function type="Enumeration" value="0x00000001"/>
    //     <PKCS_11InputParameters type="ByteString" value="01"/>
    //   </RequestPayload>
    s.check(
        OP,
        "PKCS#11",
        "C_Initialize",
        "PKCS#11 (Function 1, C_Initialize)",
        |s| {
            // C_Initialize is 1: its place in CK_FUNCTION_LIST_3_0 (KMIP
            // 2.1 section 11.38). The input is the version of the interface,
            // 1: what the profile sends (PKCS11-M-1).
            s.go("PKCS#11", |c| {
                c.pkcs11(kmipkit::spec::Enumeration::value(
                    kmipkit::spec::Pkcs11Function::CInitialize,
                ))
                .with(|r| r.input_parameters = Some(vec![1].into()))
            })
            .map(|_| ())
        },
    );
    // [operations/interop/begin]
    // The server takes the mark of the beginning of an interoperability test.
    // KMIP: Interop (6.1.25 in 2.0, 6.1.26 in 2.1, 6.1.32 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Interop"/>
    //   <RequestPayload>
    //     <InteropFunction type="Enumeration" value="Begin"/>
    //     <InteropIdentifier type="TextString" value="kmipkit-interop"/>
    //   </RequestPayload>
    s.check(
        OP,
        "Interop",
        "Begin",
        "Interop (Begin, an identifier)",
        |s| {
            s.go("Interop", |c| {
                c.interop(InteropFunction::Begin, "kmipkit-interop")
            })
            .map(|_| ())
        },
    );
    // Never sent, whatever the options: the server that does it makes invalid
    // the credential of whoever asks (KMIP 2.1, section 6.1.48; 3.0 the same).
    // [operations/re-provision/never-sent]
    // Never sent, with any option: a server that does it takes away the credential of whoever asks.
    // KMIP: Re-Provision (6.1.44 in 2.0, 6.1.48 in 2.1, 6.1.55 in 3.0).
    // No message here: it is not sent.
    s.not_run(
        OP,
        "Re-Provision",
        "never sent",
        "nothing",
        "it would make the credential of this run invalid",
    );
}
