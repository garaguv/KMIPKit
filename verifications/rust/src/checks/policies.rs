//! The package of crypto-agility, `kmipkit-agility`, against the server: the
//! keys its recipes make, the requests its rules refuse, fill in or report,
//! and what it does over time (rotation, migration, encrypting again, two
//! signatures). `agility.rs` measures what the server does by itself; here
//! the library does the work, and a check that does not pass says what a
//! program with policies cannot do on this server.
//!
//! The central server is not here: it needs a certificate of a server,
//! which a verification is not given
//! (`verifications/cosmian/agility-examples.sh` runs it).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kmipkit::Error;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{ApplicationSpecificInformation, Attribute};
use kmipkit::protocol::objects::{Certificate, ManagedObject};
use kmipkit::spec::{
    CertificateType, CryptographicAlgorithm, HashingAlgorithm, PaddingMethod, Tag,
};
use kmipkit_agility::{
    Capability, ChangeKind, Created, Encrypted, FindingKind, Guard, InventoryOptions, KeyError,
    MadeUnder, Mode, Policy, ReencryptOptions, RenewOptions, RotateOptions, Rotated,
    RotationProblemKind, RulesToday, SignWith, SignatureCheck, Source, Store, TAG_NAMESPACE,
    VerifyOptions, renew_certificate,
};

use crate::harness::{Area, Checked, Fail, Outcome, Session, ensure};
use crate::{kit, local};

use super::operations::issued;

/// The plaintext the checks encrypt and sign.
const PLAINTEXT: &[u8] = b"kmipkit crypto-agility";

/// The policy of the checks, with the length of its data keys. Its rules
/// are of *Create* only, so that what a check cleans up is never refused.
fn policy_text(length: u32) -> String {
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

fn policy(length: u32) -> Checked<Policy> {
    Policy::from_yaml(&policy_text(length))
        .map_err(|error| Fail::wrong(format!("the policy cannot be read: {error}")))
}

pub fn run(s: &mut Session) {
    recipes(s);
    rules(s);
    marks(s);
    new_versions(s);
    rotation(s);
    migration(s);
    encrypting_again(s);
    signatures(s);
    certificates(s);
}

/// Runs `body` with every request of the connection under `guard`. The
/// connection is dropped afterwards, so that no other check has the guard.
fn guarded(s: &mut Session, guard: &Guard, body: impl FnOnce(&mut Session) -> Checked) -> Checked {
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
fn make(s: &mut Session, guard: &Guard, recipe: &str, name: &str) -> Checked<Created> {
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
    s.check(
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
    s.check(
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
    s.check(
        Area::Policies,
        "Policy: whether the server can make its keys",
        "what the check says, and what the server does",
        "Query; Create and Create Key Pair (as each recipe says)",
        |s| {
            under_policy(s, 256, |s, guard| {
                let report = policy(256)?.check(s.client()?);
                let report = s.keep(report).map_err(|e| Session::fail("Query", e))?;
                for recipe in report.recipes {
                    s.note(format!(
                        "{}: {} ({})",
                        recipe.recipe, recipe.can, recipe.why
                    ));
                    let name = s.name();
                    let made = match make(s, guard, &recipe.recipe, &name) {
                        Ok(_) => true,
                        Err(Fail(Outcome::Refused { .. })) => false,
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
            })
        },
    );
}

fn rules(s: &mut Session) {
    s.check(
        Area::Policies,
        "Policy: what a rule refuses is not sent",
        "an AES-128 key, where the policy asks for 256 bits",
        "Create (AES-128, refused before it is sent); Locate (Name)",
        |s| {
            under_policy(s, 256, |s, _| {
                let name = s.name();
                let call = s.client()?.create_aes_key(128).name(&name).send();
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
    s.check(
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
    s.check(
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
    s.check(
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
                    c.locate().attribute(Attribute::ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: TAG_NAMESPACE.into(), data: Some(mark) }))
                })?;
                ensure(found.unique_identifiers.contains(&key), || {
                    "Locate by the mark does not find the key".into()
                })
            })
        },
    );
    s.check(
        Area::Inventory,
        "Policy: the inventory",
        "a key made under the policy, and one the policy would refuse today; whether each resists a quantum computer; the inventory as CSV and as a CBOM",
        "Create (as the recipe says); Create (AES-128, without the policy); Locate and Get Attributes of every key",
        |s| {
            let old = s.go("Create", |c| {
                c.create_aes_key(128)
                    .usage(kit::cipher_usage())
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
                ensure(inventory.complete, || "the inventory is not complete".into())?;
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
                    || format!("quantum safe: AES-256 {:?}, AES-128 {:?}", key.quantum_safe, old.quantum_safe),
                )?;
                let (csv, cbom) = (inventory.csv(), inventory.cbom());
                ensure(
                    csv.matches("\r\n").count() == inventory.keys.len() + 1
                        && csv.contains(&format!("{},Symmetric Key,", key.unique_identifier)),
                    || "the CSV has not a row for each key".into(),
                )?;
                ensure(
                    cbom.contains("\"specVersion\": \"1.6\"")
                        && cbom.contains(&format!("\"bom-ref\": \"key:{}\"", key.unique_identifier)),
                    || "the CBOM has not the key".into(),
                )
            })
        },
    );
}

fn new_versions(s: &mut Session) {
    s.check(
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
    s.check(
        Area::Rotate,
        "Policy: a key rotated by its name",
        "AES-256, with what the old key encrypted",
        "Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt with the old key; Encrypt and Decrypt with the new one",
        |s| {
            under_policy(s, 256, |s, guard| {
                let name = s.name();
                let old = make_active(s, guard, "dek", &name)?.unique_identifier;
                let before = encrypt(s, &old)?;
                let rotated =
                    guard.rotate(s.client()?, "dek", &name, RotateOptions::default());
                let rotated = step(s, "Re-key by policy", rotated)?;
                let new = replaced(s, guard, &name, &rotated)?;
                expect_decrypts(s, &before)?;
                let after = encrypt(s, &new)?;
                expect_decrypts(s, &after)
            })
        },
    );
    s.check(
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
    s.check(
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

fn migration(s: &mut Session) {
    s.check(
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
        s.check(
            Area::Migrate,
            row,
            variant,
            "Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key and Encrypt with the new one; Decrypt",
            |s| {
                under_policy(s, 256, |s, guard| {
                    let name = s.name();
                    let old = make_active(s, guard, "dek", &name)?.unique_identifier;
                    let before = encrypt(s, &old)?;
                    let rotated =
                        guard.rotate(s.client()?, "dek", &name, RotateOptions::default());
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
    s.check(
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
                let keys = [("signing", short), ("signing-long", long)]
                    .map(|(recipe, name)| SignWith::new(recipe, name).parameters(parameters.clone()));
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

/// The list of the certificates that end soon, and the renewal of one
/// (docs/certificates.md). They need no policy.
fn certificates(s: &mut Session) {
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
