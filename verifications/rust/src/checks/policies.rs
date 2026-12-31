//! The package of crypto-agility, `kmipkit-agility`, against the server: the
//! keys its recipes make, the requests its rules refuse, fill in or report,
//! and what it does over time (rotation, migration, encrypting again, two
//! signatures). `agility.rs` measures what the server does by itself; here
//! the library does the work, and a check that does not pass says what a
//! program with policies cannot do on this server.
//!
//! Where policies are kept, and the central server, are in `policy_places.rs`.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{
    ApplicationSpecificInformation, Attribute, CryptographicParameters,
};
use kmipkit::protocol::objects::{Certificate, ManagedObject};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{
    CertificateRequestType, CertificateType, CryptographicAlgorithm, HashingAlgorithm, LinkType,
    PaddingMethod, Tag,
};
use kmipkit::{Error, Version};
use kmipkit_agility::{
    Capability, ChangeKind, Created, Encrypted, FindingKind, Guard, InventoryOptions, KeyError,
    MadeUnder, Makes, Mode, Policy, Recipe, ReencryptOptions, RenewOptions, RotateOptions, Rotated,
    RotationProblemKind, RulesToday, SignWith, SignatureCheck, Source, Store, TAG_NAMESPACE,
    VerifyOptions, renew_certificate,
};

use crate::harness::{Area, Checked, Fail, Outcome, Session, ensure};
use crate::options::option;
use crate::{kit, local};

use super::operations::{issued, link_attribute};

/// The plaintext the checks encrypt and sign.
const PLAINTEXT: &[u8] = b"kmipkit crypto-agility";

/// The policy of the checks, with the length of its data keys. Its rules
/// are of *Create* only, so that what a check cleans up is never refused.
pub(super) fn policy_text(length: u32) -> String {
    format!(
        "format: 1
name: interop
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: {length}
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  signing:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 2048}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
  signing-long:
    object_type: Key Pair
    attributes: {{Cryptographic Algorithm: RSA, Cryptographic Length: 3072}}
    private_key_attributes: {{Cryptographic Usage Mask: [Sign]}}
    public_key_attributes: {{Cryptographic Usage Mask: [Verify]}}
rules:
  - rule: length
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {{at_least: {length}}}
  - rule: contact
    operations: [Create]
    field: Contact Information
    fill: kmipkit-interop@example.com
"
    )
}

pub(super) fn policy(length: u32) -> Checked<Policy> {
    read(&policy_text(length))
}

fn read(text: &str) -> Checked<Policy> {
    Policy::from_yaml(text)
        .map_err(|error| Fail::wrong(format!("the policy cannot be read: {error}")))
}

pub fn run(s: &mut Session) {
    if let Some(path) = option("policy") {
        theirs(s, Path::new(&path));
    }
    recipes(s);
    rules(s);
    marks(s);
    new_versions(s);
    rotation(s);
    rotation_over_the_pool(s);
    migration(s);
    encrypting_again(s);
    signatures(s);
    hybrid_signatures(s);
    certificates(s);
    inventory_without_policies(s);
    of_the_issuer(s);
}

/// The rows that `--policy` runs with its own recipes ([`theirs`]).
const OF_THEIR_RECIPES: [&str; 5] = [
    "Policy: a key by recipe",
    "Policy: a key pair by recipe",
    "Policy: whether the server can make its keys",
    "Policy: a key rotated by its name",
    "Policy: a key pair rotated by its name",
];

/// A check that needs the rules of this program: with policies of the user it
/// is not run, since theirs may say anything else.
#[track_caller]
pub(super) fn ours(
    s: &mut Session,
    area: Area,
    row: &str,
    variant: &str,
    sent: &str,
    body: impl Fn(&mut Session) -> Checked,
) {
    if option("policy").is_none() {
        s.check(area, row, variant, sent, body);
    } else if !OF_THEIR_RECIPES.contains(&row) {
        let why = "needs the policy of this program, and --policy gives another";
        s.not_run(area, row, variant, sent, why);
    }
}

/// Runs `body` with every request of the connection under `guard`. The
/// connection is dropped afterwards, so that no other check has the guard.
pub(super) fn guarded(
    s: &mut Session,
    guard: &Guard,
    body: impl FnOnce(&mut Session) -> Checked,
) -> Checked {
    s.client()?.set_request_hook(guard.hook());
    let outcome = body(s);
    s.reconnect();
    outcome
}

/// The same, under a guard of its own that enforces the policy.
fn under_policy(
    s: &mut Session,
    length: u32,
    body: impl FnOnce(&mut Session, &Guard) -> Checked,
) -> Checked {
    let guard = Guard::new(policy(length)?, Mode::Enforce);
    guarded(s, &guard, |s| body(s, &guard))
}

/// What a step of the package gave. What it says by itself, and is no
/// failure of a request, is a wrong result.
fn step<T>(s: &mut Session, step: &str, result: Result<T, KeyError>) -> Checked<T> {
    match result {
        Ok(value) => Ok(value),
        Err(KeyError::Client(error)) => s.keep(Err(error)).map_err(|e| Session::fail(step, e)),
        Err(error) => Err(Fail::wrong(format!("{step}: {error}"))),
    }
}

/// A key made by a recipe.
pub(super) fn make(s: &mut Session, guard: &Guard, recipe: &str, name: &str) -> Checked<Created> {
    let made = guard.create_key(s.client()?, recipe, name);
    let made = s
        .keep(made)
        .map_err(|e| Session::fail("Create by recipe", e))?;
    s.track(&made.unique_identifier);
    if let Some(public) = &made.public_key {
        s.track(public);
    }
    Ok(made)
}

/// The same, *Active*.
fn make_active(s: &mut Session, guard: &Guard, recipe: &str, name: &str) -> Checked<Created> {
    let made = make(s, guard, recipe, name)?;
    kit::activate(s, &made.unique_identifier)?;
    if let Some(public) = &made.public_key {
        kit::activate(s, public)?;
    }
    Ok(made)
}

/// What a rotation or a migration made, with nothing left to look at.
fn replaced(s: &mut Session, guard: &Guard, name: &str, done: &Rotated) -> Checked<Identifier> {
    let new = done.created.unique_identifier.clone();
    s.track(&new);
    for problem in &done.problems {
        s.note(format!("{:?}: {problem}", problem.kind));
    }
    ensure(done.problems.is_empty(), || {
        let kinds: Vec<_> = done.problems.iter().map(|p| p.kind).collect();
        format!("the new key was made, with problems: {kinds:?}")
    })?;
    let in_use = guard.key(s.client()?, name);
    let in_use = step(s, "the key by its name", in_use)?;
    ensure(in_use == new, || {
        format!("the name leads to {in_use}, not to the new key {new}")
    })?;
    Ok(new)
}

fn encrypt(s: &mut Session, id: &Identifier) -> Checked<Encrypted> {
    let answer = s.go("Encrypt", |c| {
        c.encrypt(id, PLAINTEXT).parameters(kit::gcm())
    })?;
    let encrypted = Encrypted::try_from(answer).map_err(|e| Session::fail("Encrypt", e))?;
    Ok(encrypted.parameters(kit::gcm()))
}

fn expect_decrypts(s: &mut Session, encrypted: &Encrypted) -> Checked {
    let answer = s.go("Decrypt", |c| {
        let mut call = c
            .decrypt(&encrypted.unique_identifier, encrypted.data.clone())
            .parameters(kit::gcm());
        if let Some(iv) = &encrypted.iv_counter_nonce {
            call = call.iv(iv.clone());
        }
        if let Some(tag) = &encrypted.authenticated_encryption_tag {
            call = call.tag(tag.clone());
        }
        call
    })?;
    ensure(
        answer.data.is_some_and(|data| data[..] == *PLAINTEXT),
        || "Decrypt gave something else than what was encrypted".into(),
    )
}

fn recipes(s: &mut Session) {
    // [agility-policies/a-key-by-recipe]
    // The program asks for the recipe and says no algorithm: the server has a key of the algorithm
    // and the length that the policy says, with the name of the program.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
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
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s,
        Area::Policies,
        "Policy: a key by recipe",
        "AES-256, named by the program",
        "Create (as the recipe says); Get Attributes (Cryptographic Algorithm, Cryptographic Length); Locate (Name)",
        |s| {
            under_policy(s, 256, |s, guard| {
                let name = s.name();
                let key = make(s, guard, "dek", &name)?.unique_identifier;
                let read = kit::attributes(
                    s,
                    &key,
                    &[Tag::CryptographicAlgorithm, Tag::CryptographicLength],
                )?;
                for expected in [
                    Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
                    Attribute::CryptographicLength(256),
                ] {
                    ensure(read.contains(&expected), || {
                        format!("the key does not have {expected:?}")
                    })?;
                }
                let found = s.go("Locate", |c| c.locate().name(&name))?;
                ensure(found.unique_identifiers == [key], || {
                    "Locate by its Name does not give the key alone".into()
                })
            })
        },
    );
    // [agility-policies/a-key-pair-by-recipe]
    // Both keys of the pair are as the recipe says, and each is found by its name.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (172 characters)"/>
    //       </ApplicationSpecificInformation>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-public"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
    ours(
        s,
        Area::Policies,
        "Policy: a key pair by recipe",
        "RSA-2048, each key with its Name",
        "Create Key Pair (as the recipe says); Activate both; the key by its name, of each",
        |s| {
            under_policy(s, 256, |s, guard| {
                let name = s.name();
                let made = make_active(s, guard, "signing", &name)?;
                let public = made
                    .public_key
                    .ok_or_else(|| Fail::wrong("no public key was given"))?;
                for (name, key) in [
                    (name.clone(), made.unique_identifier),
                    (format!("{name}{}", kmipkit_agility::PUBLIC_SUFFIX), public),
                ] {
                    let found = guard.key(s.client()?, &name);
                    let found = step(s, "the key by its name", found)?;
                    ensure(found == key, || {
                        format!("{name} leads to {found}, not {key}")
                    })?;
                }
                Ok(())
            })
        },
    );
    // [agility-policies/whether-the-server-can-make-its-keys]
    // What the library says that the server can make, before anything is made, is what the server
    // does.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Query"/>
    //   <RequestPayload>
    //     <QueryFunction type="Enumeration" value="QueryOperations"/>
    //     <QueryFunction type="Enumeration" value="QueryObjects"/>
    //     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    //   </RequestPayload>
    ours(
        s,
        Area::Policies,
        "Policy: whether the server can make its keys",
        "what the check says, and what the server does",
        "Query; Create and Create Key Pair (as each recipe says)",
        |s| under_policy(s, 256, |s, guard| foreseen(s, guard, &policy(256)?)),
    );
}

/// Whether the server makes the keys of `policy` that its check says.
fn foreseen(s: &mut Session, guard: &Guard, policy: &Policy) -> Checked {
    let report = policy.check(s.client()?);
    let report = s.keep(report).map_err(|e| Session::fail("Query", e))?;
    for recipe in report.recipes {
        s.note(format!(
            "{}: {} ({})",
            recipe.recipe, recipe.can, recipe.why
        ));
        let name = s.name();
        let made = match make(s, guard, &recipe.recipe, &name) {
            Ok(_) => true,
            Err(Fail(Outcome::Refused { .. } | Outcome::NotInVersion(_))) => false,
            Err(other) => return Err(other),
        };
        let right = match recipe.can {
            Capability::Yes => made,
            Capability::No => !made,
            _ => true,
        };
        ensure(right, || {
            format!(
                "the check says {} of {}, and the server {} it",
                recipe.can,
                recipe.recipe,
                if made { "made" } else { "did not make" }
            )
        })?;
    }
    Ok(())
}

fn rules(s: &mut Session) {
    // [agility-policies/what-a-rule-refuses-is-not-sent]
    // The library refuses a key shorter than the policy says, with the reason, and the server never
    // has it.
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
    ours(
        s,
        Area::Policies,
        "Policy: what a rule refuses is not sent",
        "an AES-128 key, where the policy asks for 256 bits",
        "Create (AES-128, refused before it is sent); Locate (Name)",
        |s| {
            under_policy(s, 256, |s, _| {
                let name = s.name();
                let call = s
                    .client()?
                    .create_aes_key(128, KeyPurpose::Encrypt)
                    .unwrap()
                    .name(&name)
                    .send();
                match s.keep(call) {
                    Err(Error::Refused(reason)) => {
                        ensure(reason.contains("length"), || {
                            format!("the refusal does not name the rule: {reason}")
                        })?;
                    }
                    Err(other) => return Err(Session::fail("Create", other)),
                    Ok(made) => {
                        s.track(&made.unique_identifier);
                        return Err(Fail::wrong("the AES-128 key was made"));
                    }
                }
                let found = s.go("Locate", |c| c.locate().name(&name))?;
                ensure(found.unique_identifiers.is_empty(), || {
                    "the server has the refused key".into()
                })
            })
        },
    );
    // [agility-policies/a-field-a-rule-fills]
    // The rule adds an attribute that the program did not write, and the key has it.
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
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (133 characters)"/>
    //       </ApplicationSpecificInformation>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s,
        Area::Policies,
        "Policy: a field a rule fills in",
        "Contact Information",
        "Create (AES-256, the rule adds the attribute); Get Attributes (Contact Information)",
        |s| {
            under_policy(s, 256, |s, _| {
                let key = kit::create_aes(s, 256, kit::cipher_usage())?;
                let read = kit::attribute(s, &key, Tag::ContactInformation)?;
                let expected = Attribute::ContactInformation("kmipkit-interop@example.com".into());
                ensure(read.as_ref() == Some(&expected), || {
                    format!("the key has {read:?}")
                })
            })
        },
    );
    // [agility-policies/warn-mode-sends-and-reports]
    // In warn mode the request goes as the program wrote it, and the program is told what the rule
    // would have added.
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
    ours(
        s,
        Area::Policies,
        "Policy: warn mode sends and reports",
        "a field it would fill in",
        "Create (AES-256, sent as it is); Get Attributes (Contact Information)",
        |s| {
            let guard = Guard::new(policy(256)?, Mode::Warn);
            let kinds = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&kinds);
            guard.on_finding(move |finding| {
                let mut seen = seen.lock().unwrap_or_else(|e| e.into_inner());
                seen.push((finding.kind, finding.enforced));
            });
            guarded(s, &guard, |s| {
                let key = kit::create_aes(s, 256, kit::cipher_usage())?;
                let read = kit::attribute(s, &key, Tag::ContactInformation)?;
                ensure(read.is_none(), || format!("the key has {read:?}"))?;
                let seen = kinds.lock().unwrap_or_else(|e| e.into_inner());
                ensure(seen.contains(&(FindingKind::Filled, false)), || {
                    format!("the rule was not reported: {seen:?}")
                })
            })
        },
    );
}

fn marks(s: &mut Session) {
    // [agility-policies/the-mark-of-the-policies-in-a-key]
    // A key made by a recipe says which one, and is found by it.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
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
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s,
        Area::Policies,
        "Policy: the mark of the policies in a key",
        "Application Specific Information",
        "Create (as the recipe says, marked); Get Attributes (Application Specific Information); Locate (by it)",
        |s| {
            under_policy(s, 256, |s, guard| {
                let name = s.name();
                let key = make(s, guard, "dek", &name)?.unique_identifier;
                let mark = kit::attributes(s, &key, &[Tag::ApplicationSpecificInformation])?
                    .into_iter()
                    .find_map(|attribute| match attribute {
                        Attribute::ApplicationSpecificInformation(information)
                            if information.namespace == TAG_NAMESPACE =>
                        {
                            information.data
                        }
                        _ => None,
                    })
                    .ok_or_else(|| Fail::wrong("the key has no mark"))?;
                ensure(mark.contains("\"recipe\":\"dek\""), || {
                    format!("the mark does not name the recipe: {mark}")
                })?;
                let found = s.go("Locate", |c| {
                    c.locate()
                        .attribute(Attribute::ApplicationSpecificInformation(
                            ApplicationSpecificInformation {
                                namespace: TAG_NAMESPACE.into(),
                                data: Some(mark),
                            },
                        ))
                })?;
                ensure(found.unique_identifiers.contains(&key), || {
                    "Locate by the mark does not find the key".into()
                })
            })
        },
    );
    // [agility-inventory/the-inventory]
    // The inventory has every key, and says which was made under the policy in force, which the
    // policy would refuse today and which resist a quantum computer. Both forms, CSV and CBOM, have
    // them.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <MaximumItems type="Integer" value="500"/>
    //     <Attributes>
    //       <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s,
        Area::Inventory,
        "Policy: the inventory",
        "a key made under the policy, and one the policy would refuse today; whether each resists a quantum computer; the inventory as CSV and as a CBOM",
        "Create (as the recipe says); Create (AES-128, without the policy); Locate and Get Attributes of every key",
        |s| {
            let old = s.go("Create", |c| {
                c.create_aes_key(128, KeyPurpose::Encrypt).unwrap()
            })?;
            let old = old.unique_identifier;
            s.track(&old);
            under_policy(s, 256, |s, guard| {
                let name = s.name();
                let key = make(s, guard, "dek", &name)?.unique_identifier;
                let inventory = guard.inventory(s.client()?, InventoryOptions::default());
                let inventory = s
                    .keep(inventory)
                    .map_err(|e| Session::fail("the inventory", e))?;
                ensure(inventory.complete, || {
                    "the inventory is not complete".into()
                })?;
                let of = |id: &Identifier| {
                    inventory
                        .keys
                        .iter()
                        .find(|key| key.unique_identifier == *id)
                        .ok_or_else(|| Fail::wrong(format!("{id} is not in the inventory")))
                };
                let (key, old) = (of(&key)?, of(&old)?);
                ensure(
                    key.made_under == MadeUnder::InForce && key.today == RulesToday::Allowed,
                    || format!("the new key: {:?}, {:?}", key.made_under, key.today),
                )?;
                ensure(
                    old.made_under == MadeUnder::Unmarked
                        && matches!(&old.today, RulesToday::Refused { rule, .. } if rule == "length"),
                    || format!("the AES-128 key: {:?}, {:?}", old.made_under, old.today),
                )?;
                ensure(
                    key.quantum_safe == Some(true) && old.quantum_safe == Some(true),
                    || {
                        format!(
                            "quantum safe: AES-256 {:?}, AES-128 {:?}",
                            key.quantum_safe, old.quantum_safe
                        )
                    },
                )?;
                let (csv, cbom) = (inventory.csv(), inventory.cbom());
                ensure(
                    csv.matches("\r\n").count() == inventory.keys.len() + 1
                        && csv.contains(&format!("{},Symmetric Key,", key.unique_identifier)),
                    || "the CSV has not a row for each key".into(),
                )?;
                ensure(
                    cbom.contains("\"specVersion\": \"1.6\"")
                        && cbom
                            .contains(&format!("\"bom-ref\": \"key:{}\"", key.unique_identifier)),
                    || "the CBOM has not the key".into(),
                )
            })
        },
    );
}

fn new_versions(s: &mut Session) {
    // [agility-store/a-new-version-while-the-program-runs]
    // When the file of the policy changes, the next key is made as the new version says, without
    // starting the program again.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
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
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s,
        Area::Store,
        "Policy: a new version while the program runs",
        "from a folder",
        "Create (as the recipe says: AES-128); the policy changes; Create (as the recipe says: AES-256); Get Attributes (Cryptographic Length)",
        |s| {
            let folder = std::env::temp_dir().join(s.name());
            let outcome = from_folder(s, &folder);
            let _ = std::fs::remove_dir_all(&folder);
            outcome
        },
    );
}

fn from_folder(s: &mut Session, folder: &std::path::Path) -> Checked {
    let local = |error: std::io::Error| Fail::wrong(format!("the folder of policies: {error}"));
    let file = folder.join("interop.yaml");
    std::fs::create_dir_all(folder).map_err(local)?;
    std::fs::write(&file, policy_text(128)).map_err(local)?;
    let store = Store::builder(Source::folder(folder))
        // Read again when the check says, not by itself.
        .every(std::time::Duration::from_secs(3600))
        .build();
    let guard = store
        .guard(Mode::Enforce)
        .map_err(|error| Fail::wrong(format!("the store: {error}")))?;
    guarded(s, &guard, |s| {
        for length in [128, 256] {
            if length == 256 {
                std::fs::write(&file, policy_text(256)).map_err(local)?;
                let changes = store.refresh();
                ensure(
                    changes.iter().any(|c| c.kind == ChangeKind::Applied),
                    || format!("the new version was not applied: {changes:?}"),
                )?;
            }
            let name = s.name();
            let key = make(s, &guard, "dek", &name)?.unique_identifier;
            let read = kit::attribute(s, &key, Tag::CryptographicLength)?;
            ensure(read == Some(Attribute::CryptographicLength(length)), || {
                format!("the key has {read:?}, the policy says {length}")
            })?;
        }
        Ok(())
    })
}

fn rotation(s: &mut Session) {
    // [agility-rotate/a-key-rotated-by-its-name]
    // The program goes on with the same name: it is now that of the new key. What the old one
    // encrypted can still be decrypted.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKey"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    ours(
        s,
        Area::Rotate,
        "Policy: a key rotated by its name",
        "AES-256, with what the old key encrypted",
        "Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt with the old key; Encrypt and Decrypt with the new one",
        |s| {
            under_policy(s, 256, |s, guard| {
                let name = s.name();
                let old = make_active(s, guard, "dek", &name)?.unique_identifier;
                let before = encrypt(s, &old)?;
                let rotated = guard.rotate(s.client()?, "dek", &name, RotateOptions::default());
                let rotated = step(s, "Re-key by policy", rotated)?;
                let new = replaced(s, guard, &name, &rotated)?;
                expect_decrypts(s, &before)?;
                let after = encrypt(s, &new)?;
                expect_decrypts(s, &after)
            })
        },
    );
    // [agility-rotate/a-key-pair-rotated-by-its-name]
    // The name is now that of the new pair.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKeyKeyPair"/>
    //   <RequestPayload>
    //     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    ours(
        s,
        Area::Rotate,
        "Policy: a key pair rotated by its name",
        "RSA-2048",
        "Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key by its name",
        |s| {
            under_policy(s, 256, |s, guard| {
                let name = s.name();
                make_active(s, guard, "signing", &name)?;
                let rotated = guard.rotate(s.client()?, "signing", &name, RotateOptions::default());
                let rotated = step(s, "Re-key Key Pair by policy", rotated)?;
                if let Some(public) = &rotated.created.public_key {
                    s.track(public);
                }
                replaced(s, guard, &name, &rotated).map(drop)
            })
        },
    );
    // [agility-rotate/a-key-that-is-not-due-is-not-rotated]
    // A key that was just made is not rotated when the policy says every 90 days.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="Name"/>
    //     <AttributeReference type="Enumeration" value="State"/>
    //     <AttributeReference type="Enumeration" value="ObjectType"/>
    //     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
    //     <AttributeReference type="Enumeration" value="CryptographicLength"/>
    //     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
    //     <AttributeReference type="Enumeration" value="Sensitive"/>
    //     <AttributeReference type="Enumeration" value="Extractable"/>
    //     <AttributeReference type="Enumeration" value="InitialDate"/>
    //     <AttributeReference type="Enumeration" value="ActivationDate"/>
    //     <AttributeReference type="Enumeration" value="ProtectStopDate"/>
    //     <AttributeReference type="Enumeration" value="DeactivationDate"/>
    //     <AttributeReference type="Enumeration" value="Link"/>
    //     <AttributeReference type="Enumeration" value="ApplicationSpecificInformation"/>
    //     <AttributeReference>
    //       <VendorIdentification type="TextString" value="kmipkit"/>
    //       <AttributeName type="TextString" value="agility-policy"/>
    //     </AttributeReference>
    //     <AttributeReference type="Enumeration" value="Description"/>
    //   </RequestPayload>
    ours(
        s,
        Area::Rotate,
        "Policy: a key that is not due is not rotated",
        "just made, with rotate_every 90 days",
        "Create (as the recipe says); Activate; Get Attributes (its dates)",
        |s| {
            under_policy(s, 256, |s, guard| {
                let name = s.name();
                make_active(s, guard, "dek", &name)?;
                let due = guard.rotate_if_due(s.client()?, "dek", &name, RotateOptions::default());
                let due = step(s, "Re-key if due", due)?;
                if let Some(rotated) = &due {
                    s.track(&rotated.created.unique_identifier);
                }
                ensure(due.is_none(), || "a key just made was rotated".into())
            })
        },
    );
}

/// A key rotated by an asynchronous client of a pool.
fn rotation_over_the_pool(s: &mut Session) {
    // [agility-rotate/a-key-rotated-over-the-asynchronous-pool]
    // The same rotation, with a client of the asynchronous pool: the name is now that of the new
    // key.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReKey"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    ours(
        s,
        Area::Rotate,
        "Policy: a key rotated over the asynchronous pool",
        "AES-256",
        "Create (as the recipe says); Activate; Re-key, by a client of the asynchronous pool; the key by its name",
        |s| {
            under_policy(s, 256, |s, guard| {
                let name = s.name();
                make_active(s, guard, "dek", &name)?;
                let builder = s.builder().request_hook(guard.hook());
                let rotated = super::client::wait_for(async {
                    Ok(async {
                        let mut client = builder.pool_async(2).await?.acquire().await?;
                        let options = RotateOptions::default();
                        guard.rotate_async(&mut client, "dek", &name, options).await
                    }
                    .await)
                })?;
                let rotated = step(s, "Re-key by policy", rotated)?;
                replaced(s, guard, &name, &rotated).map(drop)
            })
        },
    );
}

fn migration(s: &mut Session) {
    // [agility-migrate/a-key-migrated-to-what-the-recipe-says]
    // When the recipe asks for another length, a new key takes the name and the links, the old one
    // still decrypts, and doing it again does nothing.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-migrating"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <ApplicationSpecificInformation>
    //         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    //         <ApplicationData type="TextString"
    //             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
    //       </ApplicationSpecificInformation>
    //       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
    //     </Attributes>
    //   </RequestPayload>
    ours(
        s,
        Area::Migrate,
        "Policy: a key migrated to what the recipe says now",
        "AES-128 to AES-256, with what the old key encrypted",
        "Create (as the recipe says: AES-128); Activate; Encrypt; the policy changes; Create (AES-256); the links, the Name and Activate; the key by its name; Decrypt with the old key",
        |s| {
            under_policy(s, 128, |s, guard| {
                let name = s.name();
                let old = make_active(s, guard, "dek", &name)?.unique_identifier;
                let before = encrypt(s, &old)?;
                guard.set_policy(policy(256)?);
                let migrated = guard.migrate(s.client()?, "dek", &name);
                let migrated = step(s, "the migration", migrated)?
                    .ok_or_else(|| Fail::wrong("the AES-128 key was not migrated"))?;
                let new = replaced(s, guard, &name, &migrated)?;
                let read = kit::attribute(s, &new, Tag::CryptographicLength)?;
                ensure(read == Some(Attribute::CryptographicLength(256)), || {
                    format!("the new key has {read:?}")
                })?;
                expect_decrypts(s, &before)?;
                let again = guard.migrate(s.client()?, "dek", &name);
                let again = step(s, "the migration, again", again)?;
                ensure(again.is_none(), || "it was migrated twice".into())
            })
        },
    );
}

fn encrypting_again(s: &mut Session) {
    for (row, variant, through_the_client) in [
        (
            "Policy: data encrypted again inside the server",
            "in one batch, without giving the plaintext",
            false,
        ),
        (
            "Policy: data encrypted again through the program",
            "the plaintext comes and goes back",
            true,
        ),
    ] {
        // [agility-migrate/data-encrypted-again]
        // What the old key encrypted is encrypted with the new one, in one message that does not
        // give the plaintext or through the program, and is decrypted with it.
        // It makes 2 checks: Policy: data encrypted again inside the server: in one batch, without
        // giving the plaintext | Policy: data encrypted again through the program: the plaintext
        // comes and goes back.
        // It sends, in KMIP 2.1, for Policy: data encrypted again inside the server: in one batch,
        // without giving the plaintext (in the others change Data, Ephemeral):
        //   <Operation type="Enumeration" value="Decrypt"/>
        //   <Ephemeral type="Boolean" value="true"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="GCM"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <RandomIV type="Boolean" value="true"/>
        //       <TagLength type="Integer" value="16"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
        //     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
        //   </RequestPayload>
        ours(
            s,
            Area::Migrate,
            row,
            variant,
            "Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key and Encrypt with the new one; Decrypt",
            |s| {
                under_policy(s, 256, |s, guard| {
                    let name = s.name();
                    let old = make_active(s, guard, "dek", &name)?.unique_identifier;
                    let before = encrypt(s, &old)?;
                    let rotated = guard.rotate(s.client()?, "dek", &name, RotateOptions::default());
                    let rotated = step(s, "Re-key by policy", rotated)?;
                    let new = rotated.created.unique_identifier;
                    s.track(&new);
                    let options = ReencryptOptions::default()
                        .through_the_client(through_the_client)
                        .parameters(kit::gcm());
                    let moved = guard.reencrypt(s.client()?, "dek", &name, &before, &options);
                    let moved = step(s, "encrypting again", moved)?
                        .ok_or_else(|| Fail::wrong("the data was taken for encrypted already"))?;
                    ensure(moved.unique_identifier == new, || {
                        format!("it is under {}, not {new}", moved.unique_identifier)
                    })?;
                    expect_decrypts(s, &moved)
                })
            },
        );
    }
}

fn signatures(s: &mut Session) {
    // [agility-migrate/two-signatures-of-a-document]
    // The document has two signatures, of two keys. If one is altered, the two are not taken for
    // valid, and one is enough only if the policy says so.
    // It sends, in KMIP 2.1:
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
    //     <Data type="ByteString" value="(22 bytes)"/>
    //   </RequestPayload>
    ours(
        s,
        Area::Migrate,
        "Policy: two signatures of a document",
        "RSA-2048 and RSA-3072, PSS with SHA-256",
        "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both; the same with one altered",
        |s| {
            under_policy(s, 256, |s, guard| {
                let parameters = kit::padded(
                    CryptographicAlgorithm::Rsa,
                    Some(PaddingMethod::Pss),
                    Some(HashingAlgorithm::Sha256),
                );
                let (short, long) = (s.name(), s.name());
                make_active(s, guard, "signing", &short)?;
                make_active(s, guard, "signing-long", &long)?;
                let keys = [("signing", short), ("signing-long", long)].map(|(recipe, name)| {
                    SignWith::new(recipe, name).parameters(parameters.clone())
                });
                let signed = guard.sign_dual(s.client()?, &keys, PLAINTEXT);
                let mut signed = step(s, "two signatures", signed)?;
                let options = VerifyOptions::default();
                let checks = guard.verify_dual(s.client()?, PLAINTEXT, &signed, options);
                step(s, "verifying the two", checks)?;

                signed[0].signature[0] ^= 1;
                let checks = guard.verify_dual(s.client()?, PLAINTEXT, &signed, options);
                match checks {
                    Err(KeyError::NotVerified { .. }) => {}
                    Ok(_) => return Err(Fail::wrong("an altered signature was taken for valid")),
                    Err(error) => {
                        return step(s, "verifying one altered", Err(error));
                    }
                }
                let one = options.one_is_enough(true);
                let checks = guard.verify_dual(s.client()?, PLAINTEXT, &signed, one);
                let checks = step(s, "verifying one altered, if one is enough", checks)?;
                ensure(
                    checks[0] != SignatureCheck::Valid && checks[1] == SignatureCheck::Valid,
                    || format!("the checks are {checks:?}"),
                )
            })
        },
    );
}

/// The recipe of a post-quantum key pair, which only KMIP 3.0 has.
const POST_QUANTUM: &str = "  signing-pq:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
";

/// The same with a signature that a quantum computer does not forge.
fn hybrid_signatures(s: &mut Session) {
    // [agility-migrate/two-signatures-one-of-them-post-quantum]
    // The document has a signature of today and a post-quantum one, and the server verifies both.
    // It sends, in KMIP 3.0:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(22 bytes)"/>
    //   </RequestPayload>
    ours(
        s,
        Area::Migrate,
        "Policy: two signatures, one of them post-quantum",
        "RSA-2048 (PSS with SHA-256) and ML-DSA-65",
        "Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both",
        |s| {
            super::versions::since(s, Version::V3_0, "ML-DSA-65")?;
            under_policy(s, 256, |s, guard| {
                let text = policy_text(256).replacen("rules:", &format!("{POST_QUANTUM}rules:"), 1);
                guard.set_policy(read(&text)?);
                let (today, tomorrow) = (s.name(), s.name());
                make_active(s, guard, "signing", &today)?;
                make_active(s, guard, "signing-pq", &tomorrow)?;
                let keys = [
                    SignWith::new("signing", today).parameters(kit::padded(
                        CryptographicAlgorithm::Rsa,
                        Some(PaddingMethod::Pss),
                        Some(HashingAlgorithm::Sha256),
                    )),
                    SignWith::new("signing-pq", tomorrow).parameters(CryptographicParameters {
                        cryptographic_algorithm: Some(CryptographicAlgorithm::MlDsa65.into()),
                        ..CryptographicParameters::default()
                    }),
                ];
                let signed = guard.sign_dual(s.client()?, &keys, PLAINTEXT);
                let signed = step(s, "two signatures", signed)?;
                let options = VerifyOptions::default();
                let checks = guard.verify_dual(s.client()?, PLAINTEXT, &signed, options);
                step(s, "verifying the two", checks).map(drop)
            })
        },
    );
}

/// The list of the certificates that end soon, and the renewal of one
/// (docs/certificates.md). They need no policy.
fn certificates(s: &mut Session) {
    // [agility-certificates/the-one-that-ends-soon]
    // Of the certificates of the server, the list says that the one of 30 days ends within 60, and
    // when.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <MaximumItems type="Integer" value="500"/>
    //     <Attributes>
    //       <ObjectType type="Enumeration" value="Certificate"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        Area::Certificates,
        "Certificates: the one that ends soon",
        "of 30 days, asked for those that end within 60",
        "Register (a self-signed certificate made here); Locate, and Get Attributes and Get of every certificate",
        |s| {
            let common_name = s.name();
            let certificate_value = local::ok(local::certificate(local::rsa(), &common_name))?;
            let object = ManagedObject::Certificate(Certificate {
                certificate_type: CertificateType::X509.into(),
                certificate_value,
            });
            let id = s.go("Register", |c| c.register(object))?.unique_identifier;
            s.track(&id);
            let within = Duration::from_secs(60 * 24 * 3600);
            let options = InventoryOptions::default();
            let list = kmipkit_agility::certificates(s.client()?, within, options);
            let list = s
                .keep(list)
                .map_err(|e| Session::fail("the certificates", e))?;
            ensure(list.complete, || "the list is not complete".into())?;
            let found = list.certificates.iter();
            let mut found = found.filter(|one| one.unique_identifier == id);
            let one = found
                .next()
                .ok_or_else(|| Fail::wrong(format!("{id} is not in the list")))?;
            ensure(one.expiring == Some(true) && one.not_after.is_some(), || {
                let why = one.error.as_deref().unwrap_or("no error");
                format!(
                    "whether it ends soon: {:?}, its date: {:?}, {why}",
                    one.expiring, one.not_after
                )
            })
        },
    );
    // [agility-certificates/one-issued-again]
    // The library asks for the certificate again: there is another one, and the two are linked.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="ReCertify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        Area::Certificates,
        "Certificates: one issued again",
        "a certificate the server issued",
        "Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the server refuses without one; Get and Get Attributes of both; their links",
        |s| {
            let common_name = s.name();
            let old = issued(s, &common_name)?;
            // Whether the server activates certificates or not does not matter.
            let _ = kit::activate(s, &old);
            let mut options = RenewOptions::default();
            let renewed = renew_certificate(s.client()?, &old, &options);
            let mut renewed = step(s, "the renewal", renewed);
            if matches!(renewed, Err(Fail(Outcome::Refused { .. }))) {
                let request = local::ok(local::certificate_request(local::rsa(), &common_name))?;
                options = options.certificate_request(request);
                let again = renew_certificate(s.client()?, &old, &options);
                let again = step(s, "the renewal with a certificate request", again);
                if again.is_ok() {
                    s.note("the server renews the certificate with its request sent again");
                    renewed = again;
                }
            }
            let renewed = renewed?;
            let new = &renewed.created.unique_identifier;
            s.track(new);
            for problem in &renewed.problems {
                s.note(format!("{:?}: {problem}", problem.kind));
            }
            // Issued one after the other, the two can end at the same time.
            let kinds = renewed.problems.iter().map(|p| p.kind);
            let kinds: Vec<_> = kinds.filter(|k| *k != RotationProblemKind::Dates).collect();
            ensure(kinds.is_empty(), || {
                format!("the new certificate was made, with problems: {kinds:?}")
            })?;
            let by = &renewed.replaced.replaced_by;
            ensure(*new != old && by.as_ref() == Some(new), || {
                format!("{old} is replaced by {by:?}, and the new one is {new}")
            })
        },
    );
}

/// What is in the server, for a program without policies.
fn inventory_without_policies(s: &mut Session) {
    // [agility-inventory/without-policies-with-the-certificates]
    // Without any policy, the inventory has a key and a certificate, and both are in one CBOM.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Locate"/>
    //   <RequestPayload>
    //     <MaximumItems type="Integer" value="500"/>
    //     <Attributes>
    //       <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        Area::Inventory,
        "Inventory: without policies, with the certificates",
        "a key and a certificate, in one CBOM",
        "Create (AES-256); Register (a self-signed certificate made here); Locate, Get Attributes and Get of every key and certificate",
        &["Create", "Register", "Locate", "Get Attributes", "Get"],
        |s| {
            let key = kit::create_aes(s, 256, kit::cipher_usage())?;
            let common_name = s.name();
            let certificate_value = local::ok(local::certificate(local::rsa(), &common_name))?;
            let object = ManagedObject::Certificate(Certificate {
                certificate_type: CertificateType::X509.into(),
                certificate_value,
            });
            let certificate = kit::register(s, object, Vec::new())?;
            let options = InventoryOptions::default();
            let keys = kmipkit_agility::inventory(s.client()?, options);
            let keys = s
                .keep(keys)
                .map_err(|e| Session::fail("the inventory", e))?;
            let within = Duration::from_secs(60 * 24 * 3600);
            let certificates = kmipkit_agility::certificates(s.client()?, within, options);
            let certificates = s
                .keep(certificates)
                .map_err(|e| Session::fail("the certificates", e))?;
            ensure(keys.complete && certificates.complete, || {
                "the inventory is not complete".into()
            })?;
            let one = keys.keys.iter().find(|one| one.unique_identifier == key);
            let one = one.ok_or_else(|| Fail::wrong(format!("{key} is not in the inventory")))?;
            ensure(
                one.quantum_safe == Some(true) && one.length == Some(256),
                || format!("the key is {one:?}"),
            )?;
            let cbom = keys.cbom_with(&certificates);
            ensure(
                cbom.contains(&format!("\"bom-ref\": \"key:{key}\""))
                    && cbom.contains(&format!("\"bom-ref\": \"certificate:{certificate}\"")),
                || "the CBOM has not the key and the certificate".into(),
            )
        },
    );
}

/// A certificate of the authority the user says. KMIP has no field to choose
/// one: it is asked for as the parent of the new certificate, a *Certificate
/// Link* (KMIP 2.1, *Link*).
fn of_the_issuer(s: &mut Session) {
    // [agility-certificates/one-of-the-authority-of-issuer]
    // The authority of the server that --issuer names signs a certificate request made here.
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Certify"/>
    //   <RequestPayload>
    //     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    //     <CertificateRequestValue type="ByteString" value="(bytes)"/>
    //     <Attributes>
    //       <Link>
    //         <LinkType type="Enumeration" value="CertificateLink"/>
    //         <LinkedObjectIdentifier type="TextString" value="authority"/>
    //       </Link>
    //     </Attributes>
    //   </RequestPayload>
    s.check_if(
        Area::Certificates,
        "Certificates: one of the authority of --issuer",
        "of a PKCS#10 request made here",
        "Get (the certificate of --issuer); Certify, with a Certificate Link to it; Get (the new certificate)",
        &["--issuer", "Certify", "Get"],
        |s| {
            let issuer = Identifier::from(option("issuer").expect("a check needs it"));
            let common_name = s.name();
            let request = local::ok(local::certificate_request(local::rsa(), &common_name))?;
            let parent = link_attribute(s.version(), LinkType::CertificateLink, &issuer).1;
            let made = s.go("Certify", |c| {
                c.certify("")
                    .attribute(parent)
                    .with(|r| {
                        r.unique_identifier = None;
                        r.certificate_request_type = Some(CertificateRequestType::Pkcs10.into());
                        r.certificate_request_value = Some(request);
                    })
            })?;
            s.track(&made.unique_identifier);
            // Read, and nothing else: it is the user's.
            let authority = certificate_of(s, &issuer)?;
            let made = certificate_of(s, &made.unique_identifier)?;
            let signed = local::issued_by(&made, &authority);
            ensure(local::ok(signed)?, || {
                "the certificate is not signed by the authority of --issuer".into()
            })
        },
    );
}

fn certificate_of(s: &mut Session, id: &Identifier) -> Checked<Vec<u8>> {
    match kit::get(s, id)? {
        ManagedObject::Certificate(certificate) => Ok(certificate.certificate_value),
        _ => Err(Fail::wrong(format!("{id} is not a certificate"))),
    }
}

// --- The policies of --policy ----------------------------------------------------------

/// The guard of the policies of `path`, and the store that keeps them if they
/// are a folder.
fn guard_of(path: &Path) -> Checked<(Guard, Option<Store>)> {
    let wrong = |error: String| Fail::wrong(format!("the policies of --policy: {error}"));
    if !path.is_dir() {
        let policy = Policy::from_file(path).map_err(|error| wrong(error.to_string()))?;
        return Ok((Guard::new(policy, Mode::Enforce), None));
    }
    // Read again when the check says, not by itself.
    let store = Store::builder(Source::folder(path)).every(Duration::from_secs(3600));
    let store = store.build();
    let guard = store.guard(Mode::Enforce);
    let guard = guard.map_err(|error| wrong(error.to_string()))?;
    Ok((guard, Some(store)))
}

/// Keys as the recipes of the user say, under the user's rules.
fn theirs(s: &mut Session, path: &Path) {
    const CAN: &str = "Policy: whether the server can make its keys";
    let guard = match guard_of(path) {
        Ok((guard, _store)) => guard,
        Err(Fail(outcome)) => {
            s.check(Area::Policies, CAN, "of --policy", "nothing", |_| {
                Err(Fail(outcome.clone()))
            });
            for (row, area) in OF_THEIR_RECIPES.into_iter().zip([
                Area::Policies,
                Area::Policies,
                Area::Policies,
                Area::Rotate,
                Area::Rotate,
            ]) {
                if row != CAN {
                    let why = "the policies of --policy cannot be read";
                    s.not_run(area, row, "of --policy", "nothing", why);
                }
            }
            return;
        }
    };
    // [agility-policies/of-the-option/can-make]
    // With the policies of --policy, what the library says that the server can make is what the
    // server does.
    // No message here: it is what those policies say.
    s.check(
        Area::Policies,
        CAN,
        "of --policy: what the check says, and what the server does",
        "Query; Create and Create Key Pair (as each recipe says)",
        |s| {
            guarded(s, &guard, |s| {
                guard
                    .policies()
                    .iter()
                    .try_for_each(|policy| foreseen(s, &guard, policy))
            })
        },
    );
    let policies = guard.policies();
    let recipes = policies.iter().flat_map(|policy| policy.recipes());
    let (pairs, objects): (Vec<&Recipe>, Vec<_>) =
        recipes.partition(|recipe| recipe.makes() == Makes::KeyPair);
    for (recipes, made, rotated, what) in [
        (objects, OF_THEIR_RECIPES[0], OF_THEIR_RECIPES[3], "a key"),
        (
            pairs,
            OF_THEIR_RECIPES[1],
            OF_THEIR_RECIPES[4],
            "a key pair",
        ),
    ] {
        if recipes.is_empty() {
            let why = format!("no recipe of --policy makes {what}");
            s.not_run(Area::Policies, made, "of --policy", "nothing", why.clone());
            s.not_run(Area::Rotate, rotated, "of --policy", "nothing", why);
        }
        for recipe in recipes {
            let variant = format!("the recipe {} of --policy", recipe.name());
            // [agility-policies/of-the-option/recipe]
            // Each recipe of --policy makes its key, as it says.
            // No message here: it is what those policies say.
            s.check(
                Area::Policies,
                made,
                &variant,
                "Create or Create Key Pair (as the recipe says); Get Attributes",
                |s| {
                    guarded(s, &guard, |s| {
                        let name = s.name();
                        let key = make(s, &guard, recipe.name(), &name)?;
                        as_the_recipe_says(s, recipe, &key.unique_identifier)
                    })
                },
            );
            // [agility-rotate/of-the-option]
            // A key of each recipe of --policy is rotated, and its name is that of the new one.
            // No message here: it is what those policies say.
            s.check(
                Area::Rotate,
                rotated,
                &variant,
                "Create or Create Key Pair (as the recipe says); Activate; Re-key or Re-key Key Pair; the key by its name",
                |s| {
                    guarded(s, &guard, |s| {
                        let name = s.name();
                        let made = make(s, &guard, recipe.name(), &name)?;
                        // The recipe may activate it.
                        for id in [Some(made.unique_identifier), made.public_key] {
                            let _ = id.map(|id| kit::activate(s, &id));
                        }
                        let options = RotateOptions::default();
                        let done = guard.rotate(s.client()?, recipe.name(), &name, options);
                        let done = step(s, "Re-key by policy", done)?;
                        if let Some(public) = &done.created.public_key {
                            s.track(public);
                        }
                        replaced(s, &guard, &name, &done).map(drop)
                    })
                },
            );
        }
    }
}

/// The key has the algorithm and the length its recipe says.
fn as_the_recipe_says(s: &mut Session, recipe: &Recipe, id: &Identifier) -> Checked {
    let version = s.version();
    for item in recipe.attributes() {
        let tag = match item.tag.known() {
            Some(tag @ (Tag::CryptographicAlgorithm | Tag::CryptographicLength)) => tag,
            _ => continue,
        };
        let has = kit::attribute(s, id, tag)?;
        let same = has.as_ref().map(|has| has.encode(version));
        ensure(matches!(&same, Some(Ok(same)) if same == item), || {
            format!("the key has {has:?}, and the recipe says {:?}", item.value)
        })?;
    }
    Ok(())
}
