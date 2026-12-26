//! What changing keys and algorithms over time needs of a server: where the
//! Name of a key goes when it is re-keyed, whether the old key still opens
//! what it encrypted, how the key in use is found again, whether a batch
//! can re-encrypt without the plaintext leaving the server, and the
//! attributes that say how safe a key must be. Each row measures something
//! a later choice of the library depends on
//! (`docs/decisions/0036-crypto-agility-a-package-of-its-own.md`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{ApplicationSpecificInformation, Attribute, Name, RotateName};
use kmipkit::protocol::objects::{ManagedObject, OpaqueObject};
use kmipkit::protocol::operations::{
    Constraint, Constraints, CreateKeyPairRequest, Data, ObjectTypes,
};
use kmipkit::spec::{CryptographicAlgorithm, LinkType, ObjectType, ProtectionLevel, State, Tag};
use kmipkit::{Error, spec};

use crate::checks::operations::{OF_THE_SERVER, expect_link, keeping_constraints, link_attribute};
use crate::harness::{Area, Checked, Fail, Session, ensure};
use crate::kit::{self, cipher_usage};

const AREA: Area = Area::Rotation;

/// The plaintext the checks encrypt.
const PLAINTEXT: &[u8] = b"kmipkit crypto-agility";

pub fn run(s: &mut Session) {
    re_key(s);
    finding_the_key_in_use(s);
    re_encrypting(s);
    replacing(s);
    protection(s);
    policy_objects(s);
    enforcing(s);
    marks(s);
}

/// What *Encrypt* returns that *Decrypt* needs back: the ciphertext, and
/// the IV and the tag the server chose (the server's default mode may be
/// GCM).
struct Sealed {
    data: Vec<u8>,
    iv: Option<Vec<u8>>,
    tag: Option<Vec<u8>>,
}

impl Sealed {
    fn of(
        data: Option<impl AsRef<[u8]>>,
        iv: Option<Vec<u8>>,
        tag: Option<Vec<u8>>,
    ) -> Checked<Sealed> {
        let data = data.ok_or_else(|| Fail::wrong("Encrypt returned no data"))?;
        Ok(Sealed {
            data: data.as_ref().to_vec(),
            iv,
            tag,
        })
    }

    /// A *Decrypt* of it with `id`.
    fn decrypt<'c>(
        &self,
        client: &'c mut kmipkit::Client,
        id: &Identifier,
    ) -> kmipkit::client::Call<'c, kmipkit::protocol::operations::DecryptRequest> {
        let mut call = client.decrypt(id, self.data.clone()).parameters(kit::gcm());
        if let Some(iv) = &self.iv {
            call = call.iv(iv.clone());
        }
        if let Some(tag) = &self.tag {
            call = call.tag(tag.clone());
        }
        call
    }
}

/// An Active AES key and what it encrypted.
fn key_with_ciphertext(s: &mut Session, bits: i32) -> Checked<(Identifier, Sealed)> {
    let id = kit::active_aes(s, bits, cipher_usage())?;
    let encrypted = s.go("Encrypt", |c| {
        c.encrypt(&id, PLAINTEXT).parameters(kit::gcm())
    })?;
    let sealed = Sealed::of(
        encrypted.data,
        encrypted.iv_counter_nonce,
        encrypted.authenticated_encryption_tag,
    )?;
    Ok((id, sealed))
}

fn decrypt(s: &mut Session, step: &str, id: &Identifier, sealed: &Sealed) -> Checked<Vec<u8>> {
    let decrypted = s.go(step, |c| sealed.decrypt(c, id))?;
    let data = decrypted
        .data
        .ok_or_else(|| Fail::wrong(format!("{step} returned no data")))?;
    Ok(data.to_vec())
}

/// The names of an object, as text.
fn names(s: &mut Session, id: &Identifier) -> Checked<Vec<String>> {
    Ok(kit::attributes(s, id, &[Tag::Name])?
        .into_iter()
        .filter_map(|attribute| match attribute {
            Attribute::Name(name) => Some(name.value),
            _ => None,
        })
        .collect())
}

fn re_key(s: &mut Session) {
    s.check(
        AREA,
        "Re-key: the Name moves to the new key",
        "an Active AES key with a Name",
        "Create (with a Name); Activate; Re-key; Get Attributes (Name) of both",
        |s| {
            let old = kit::active_aes(s, 256, cipher_usage())?;
            let name = names(s, &old)?
                .into_iter()
                .next()
                .ok_or_else(|| Fail::wrong("the key has no Name before Re-key"))?;
            let new = kit::re_key(s, &old, |_| ())?;
            let (on_new, on_old) = (names(s, &new)?, names(s, &old)?);
            s.note(format!(
                "Names of the new key: {on_new:?}; of the old key: {on_old:?}"
            ));
            // 2.1 §6.1.46, Re-key Attribute Requirements: "Set to the
            // name(s) of the existing key; all name attributes are removed
            // from the existing key".
            ensure(on_new.contains(&name), || {
                format!("the new key does not have the Name {name}")
            })?;
            ensure(on_old.is_empty(), || {
                format!("the old key still has the Name: {on_old:?}")
            })
        },
    );
    s.check(
        AREA,
        "Re-key: the old key still decrypts",
        "what it encrypted before",
        "Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it",
        |s| {
            let (old, ciphertext) = key_with_ciphertext(s, 256)?;
            kit::re_key(s, &old, |_| ())?;
            let state = kit::state(s, &old)?;
            s.note(format!("State of the old key after Re-key: {state}"));
            let opened = decrypt(s, "Decrypt with the old key", &old, &ciphertext)?;
            ensure(opened == PLAINTEXT, || {
                "the old key decrypted to something else".into()
            })
        },
    );
    s.check(
        AREA,
        "Re-key: a new Cryptographic Length",
        "AES-128 to AES-256",
        "Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the new key",
        |s| {
            let old = kit::active_aes(s, 128, cipher_usage())?;
            let new = kit::re_key(s, &old, |request| {
                request.attributes = Some(vec![Attribute::CryptographicLength(256)]);
            })?;
            let key = kit::get_bytes(s, &new)?;
            ensure(key.len() == 32, || {
                format!("the new key has {} bits", key.len() * 8)
            })
        },
    );
}

fn finding_the_key_in_use(s: &mut Session) {
    s.check(
        AREA,
        "Locate by Name and State: the key in use after Re-key",
        "Name and State Active",
        "Create (with a Name); Activate; Re-key; Locate (Name, State Active)",
        |s| {
            let name = s.name();
            let old = s
                .go("Create", |c| {
                    c.create_aes_key(256).name(&name).usage(cipher_usage())
                })?
                .unique_identifier;
            s.track(&old);
            kit::activate(s, &old)?;
            let new = kit::re_key(s, &old, |_| ())?;
            let found = s.go("Locate", |c| {
                c.locate()
                    .name(&name)
                    .attribute(Attribute::State(State::Active.into()))
            })?;
            ensure(found.unique_identifiers == [new.clone()], || {
                format!(
                    "Locate found {:?}; the key in use is {new}",
                    found.unique_identifiers
                )
            })
        },
    );
    s.check(
        AREA,
        "Locate by Rotate Name and Rotate Latest",
        "after Re-key",
        "Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; Locate (Rotate Name, Rotate Latest true)",
        |s| {
            // As the test case TC-REKEY-4: Rotate Latest is the server's to
            // keep for a key that rotates (2.1 Table 134), and with no
            // interval the server rotates nothing itself.
            let rotate_name = s.name();
            let old = s
                .go("Create", |c| {
                    c.create_aes_key(256)
                        .usage(cipher_usage())
                        .attribute(Attribute::RotateName(RotateName::new(rotate_name.clone())))
                        .attribute(Attribute::RotateAutomatic(true))
                })?
                .unique_identifier;
            s.track(&old);
            kit::activate(s, &old)?;
            let new = kit::re_key(s, &old, |_| ())?;
            let found = s.go("Locate", |c| {
                c.locate()
                    .attribute(Attribute::RotateName(RotateName::new(rotate_name.clone())))
                    .attribute(Attribute::RotateLatest(true))
            })?;
            ensure(found.unique_identifiers == [new.clone()], || {
                format!(
                    "Locate found {:?}; the latest key is {new}",
                    found.unique_identifiers
                )
            })
        },
    );
}

fn re_encrypting(s: &mut Session) {
    s.check(
        AREA,
        "Batch: Decrypt with Ephemeral, then Encrypt of its output",
        "from one AES key to another",
        "Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the output of the Decrypt) with another; Decrypt with that one",
        |s| {
            let (old, ciphertext) = key_with_ciphertext(s, 256)?;
            let new = kit::active_aes(s, 256, cipher_usage())?;
            let client = s.client()?;
            let decrypt = ciphertext.decrypt(client, &old).into_request();
            let encrypt = client
                .encrypt(&new, Data::OutputOf(spec::Data::Decrypt.into()))
                .parameters(kit::gcm())
                .into_request();
            let mut batch = client.batch();
            let decrypted = batch.add(&decrypt).map_err(|e| Session::fail("Batch", e))?;
            let encrypted = batch.add(&encrypt).map_err(|e| Session::fail("Batch", e))?;
            batch
                .ephemeral(&decrypted)
                .map_err(|e| Session::fail("Batch", e))?;
            let sent = batch.send();
            let results = s.keep(sent).map_err(|e| Session::fail("Batch", e))?;
            let came_back = results
                .get(&decrypted)
                .map_err(|e| Session::fail("Decrypt (Ephemeral)", e))?
                .data;
            let encrypted = results
                .get(&encrypted)
                .map_err(|e| Session::fail("Encrypt (the output of the Decrypt)", e))?;
            let rewrapped = Sealed::of(
                encrypted.data,
                encrypted.iv_counter_nonce,
                encrypted.authenticated_encryption_tag,
            )?;
            ensure(came_back.is_none(), || {
                "the server returned the plaintext of the ephemeral Decrypt".into()
            })?;
            let opened = decrypt_with(s, &new, &rewrapped)?;
            ensure(opened == PLAINTEXT, || {
                format!(
                    "the new key decrypted to {} bytes, not the {} of the plaintext: {}",
                    opened.len(),
                    PLAINTEXT.len(),
                    kit::hex(&opened[..opened.len().min(32)])
                )
            })
        },
    );
}

fn decrypt_with(s: &mut Session, id: &Identifier, sealed: &Sealed) -> Checked<Vec<u8>> {
    decrypt(s, "Decrypt with the new key", id, sealed)
}

fn replacing(s: &mut Session) {
    s.check(
        AREA,
        "Replacement links written by the client",
        "Replacement Object and Replaced Object",
        "Create two AES keys; Add Attribute (Link: Replacement Object) to the first and (Link: Replaced Object) to the second; Get Attributes (Link)",
        |s| {
            let old = kit::create_aes(s, 256, cipher_usage())?;
            let new = kit::create_aes(s, 256, cipher_usage())?;
            let version = s.version();
            for (from, link_type, to) in [
                (&old, LinkType::ReplacementObjectLink, &new),
                (&new, LinkType::ReplacedObjectLink, &old),
            ] {
                let (_, link) = link_attribute(version, link_type, to);
                s.go("Add Attribute", |c| c.add_attribute(from, link))?;
            }
            expect_link(s, &old, LinkType::ReplacementObjectLink, &new)?;
            expect_link(s, &new, LinkType::ReplacedObjectLink, &old)
        },
    );
    s.check(
        AREA,
        "Rotate Automatic: a short interval rotates the key",
        "Rotate Interval of 3 seconds, 4 seconds later",
        "Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get Attributes (Link: Replacement Object, Rotate Generation) of it and of each replacement",
        |s| {
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(256)
                        .usage(cipher_usage())
                        .attribute(Attribute::RotateAutomatic(true))
                        .attribute(Attribute::RotateInterval(3))
                })?
                .unique_identifier;
            s.track(&id);
            kit::activate(s, &id)?;
            std::thread::sleep(Duration::from_secs(4));
            // A key the server rotated links to its replacement (2.1
            // §4.48: Rotate Automatic). The replacement rotates in turn (Re-key
            // copies Rotate Automatic and Rotate Interval), so every
            // generation is followed and destroyed with the rest; with an
            // interval of 3 seconds the next is not due before the cleanup.
            let replacements = replacements(s, &id)?;
            let mut pending = replacements.clone();
            let mut seen = vec![id.clone()];
            while let Some(next) = pending.pop() {
                if seen.contains(&next) {
                    continue;
                }
                s.track(&next);
                pending.extend(self::replacements(s, &next)?);
                seen.push(next);
            }
            let generation = kit::attribute(s, &id, Tag::RotateGeneration)?;
            s.note(format!(
                "Rotate Generation of the key: {generation:?}; its replacements: {replacements:?}"
            ));
            // More than the key itself, which it may link to.
            ensure(seen.len() > 1, || {
                "the key has no replacement 4 seconds later".into()
            })
        },
    );
}

/// The objects `id` links to as its replacement.
fn replacements(s: &mut Session, id: &Identifier) -> Checked<Vec<Identifier>> {
    let (tag, _) = link_attribute(s.version(), LinkType::ReplacementObjectLink, id);
    Ok(kit::attributes(s, id, &[tag])?
        .into_iter()
        .filter_map(|attribute| match attribute {
            Attribute::Link(link) if link.link_type == LinkType::ReplacementObjectLink => {
                Some(link.linked_object)
            }
            Attribute::ReplacementObjectLink(linked) => Some(linked),
            _ => None,
        })
        .collect())
}

fn protection(s: &mut Session) {
    s.check(
        AREA,
        "Quantum Safe: AES-128 for 13 years is refused (QS-M-2)",
        "Protection Level High, Protection Period 409968000 seconds, Quantum Safe true",
        "Create (AES-128, Protection Level High, Protection Period 13 years), which must work; the same with Quantum Safe true: the test case QS-M-2 expects Operation Failed",
        |s| {
            // The same request without Quantum Safe first: a refusal of the
            // second is then about Quantum Safe, not about how it was
            // written.
            let protected = |c: &mut kmipkit::Client| {
                c.create_aes_key(128)
                    .usage(cipher_usage())
                    .attribute(Attribute::ProtectionLevel(ProtectionLevel::High.into()))
                    .attribute(Attribute::ProtectionPeriod(409_968_000))
                    .into_request()
            };
            let control = protected(s.client()?);
            let created = s.send("Create without Quantum Safe", &control)?;
            s.track(&created.unique_identifier);
            let mut request = protected(s.client()?);
            request.attributes.push(Attribute::QuantumSafe(true));
            let sent = s.client()?.send(&request);
            let result = s.keep(sent);
            match result {
                Err(Error::Server { reason, message, .. }) => {
                    s.note(format!("refused: {reason:?} {message:?}"));
                    Ok(())
                }
                Err(error) => Err(Session::fail("Create", error)),
                Ok(created) => {
                    s.track(&created.unique_identifier);
                    Err(Fail::wrong(
                        "the server created a 128-bit key that must stay safe for 13 years against a quantum computer",
                    ))
                }
            }
        },
    );
}

fn policy_objects(s: &mut Session) {
    s.check(
        AREA,
        "Opaque Object: Last Change Date follows a change",
        "a Name added",
        "Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add Attribute (Name); Get Attributes (Last Change Date)",
        |s| {
            let value = kit::bytes(42, 64);
            let id = kit::register(
                s,
                ManagedObject::OpaqueObject(OpaqueObject {
                    opaque_data_type: 0x8000_0001,
                    opaque_data_value: value.clone().into(),
                }),
                Vec::new(),
            )?;
            match kit::get(s, &id)? {
                ManagedObject::OpaqueObject(object) => {
                    ensure(object.opaque_data_value[..] == value[..], || {
                        "Get returned other bytes".into()
                    })?;
                }
                other => return Err(Fail::wrong(format!("Get returned {}", kit::describe(&other)))),
            }
            let digest = kit::attribute(s, &id, Tag::Digest)?;
            s.note(format!("Digest: {}", if digest.is_some() { "present" } else { "absent" }));
            // 2.1 Table 87: it "SHALL always have a value", set at Register.
            let before = last_change(s, &id)?
                .ok_or_else(|| Fail::wrong("Register left no Last Change Date"))?;
            std::thread::sleep(Duration::from_millis(1100));
            let name = Attribute::Name(Name::new(s.name()));
            s.go("Add Attribute", |c| c.add_attribute(&id, name))?;
            let after = last_change(s, &id)?;
            s.note(format!("Last Change Date before: {before}; after: {after:?}"));
            ensure(after.is_some_and(|after| after > before), || {
                "Last Change Date did not move after the change".into()
            })
        },
    );
}

fn last_change(s: &mut Session, id: &Identifier) -> Checked<Option<i64>> {
    Ok(match kit::attribute(s, id, Tag::LastChangeDate)? {
        Some(Attribute::LastChangeDate(date)) => Some(date),
        _ => None,
    })
}

/// Whether the server applies what limits the use of keys: the date after
/// which a key protects nothing more, and the constraints on what can be
/// created. A policy of the client can lean on them only where they hold.
fn enforcing(s: &mut Session) {
    s.check(
        AREA,
        "Protect Stop Date: past it, Encrypt is refused",
        "5 seconds after Create, 7 seconds later",
        "Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt",
        |s| {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs() as i64);
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(256)
                        .usage(cipher_usage())
                        .attribute(Attribute::ProtectStopDate(now + 5))
                })?
                .unique_identifier;
            s.track(&id);
            kit::activate(s, &id)?;
            s.go("Encrypt before the date", |c| {
                c.encrypt(&id, PLAINTEXT).parameters(kit::gcm())
            })?;
            // The margins allow the clocks of the two sides to differ by a
            // second or two.
            std::thread::sleep(Duration::from_secs(7));
            // 2.1 §4.41: after it the key "SHALL NOT be used for applying
            // cryptographic protection (e.g., encryption or wrapping)".
            let sent = s
                .client()?
                .encrypt(&id, PLAINTEXT)
                .parameters(kit::gcm())
                .send();
            match s.keep(sent) {
                Err(Error::Server {
                    reason, message, ..
                }) => {
                    s.note(format!("refused: {reason:?} {message:?}"));
                    Ok(())
                }
                Err(error) => Err(Session::fail("Encrypt after the date", error)),
                Ok(_) => Err(Fail::wrong(
                    "the server encrypted after the Protect Stop Date",
                )),
            }
        },
    );
    s.check_if(
        AREA,
        "Set Constraints: a Create outside them is refused",
        "symmetric keys of 256 bits only",
        "Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); Create (AES-256); Set Constraints (those of before, none or else empty); Get Constraints",
        OF_THE_SERVER,
        |s| {
            // Without the constraints first: the refusal is then theirs.
            kit::create_aes(s, 128, cipher_usage())?;
            let constraints = Constraints {
                constraints: vec![Constraint {
                    object_types: Some(ObjectTypes {
                        object_types: vec![ObjectType::SymmetricKey.into()],
                    }),
                    object_groups: None,
                    attributes: Some(vec![Attribute::CryptographicLength(256)]),
                }],
            };
            let (outside, inside) = keeping_constraints(s, |s| {
                s.go("Set Constraints", |c| c.set_constraints(Some(constraints)))?;
                // 2.1 §6.1.52 says what the constraints are, not how a server
                // applies them: this row measures whether it refuses a Create
                // that does not meet them.
                let mut create = |bits| {
                    let sent = s.client()?.create_aes_key(bits).usage(cipher_usage()).send();
                    let sent = s.keep(sent);
                    if let Ok(created) = &sent {
                        s.track(&created.unique_identifier);
                    }
                    Ok(sent)
                };
                Ok((create(128)?, create(256)?))
            })?;
            inside.map_err(|error| Session::fail("Create (AES-256)", error))?;
            match outside {
                Err(Error::Server { reason, message, .. }) => {
                    s.note(format!("refused: {reason:?} {message:?}"));
                    Ok(())
                }
                Err(error) => Err(Session::fail("Create (AES-128)", error)),
                Ok(_) => Err(Fail::wrong(
                    "the server created an AES-128 key under a constraint of 256 bits",
                )),
            }
        },
    );
}

/// The namespace of the marks the checks write: the one of the package
/// `kmipkit-agility`, which writes in each object the policies it was made
/// under (docs/agility.md).
const NAMESPACE: &str = "kmipkit-agility";

fn mark(data: &str) -> Attribute {
    Attribute::ApplicationSpecificInformation(ApplicationSpecificInformation {
        namespace: NAMESPACE.into(),
        data: Some(data.into()),
    })
}

/// The *Application Data* of each *Application Specific Information* of
/// the object, of any namespace, as *Get Attributes* returns them.
fn marks_of(s: &mut Session, id: &Identifier) -> Checked<Vec<String>> {
    let found = kit::attributes(s, id, &[Tag::ApplicationSpecificInformation])?;
    Ok(found
        .into_iter()
        .filter_map(|attribute| match attribute {
            Attribute::ApplicationSpecificInformation(information) => Some(format!(
                "{}: {}",
                information.namespace,
                information.data.unwrap_or_default()
            )),
            _ => None,
        })
        .collect())
}

fn has_mark(s: &mut Session, id: &Identifier, data: &str, which: &str) -> Checked {
    let found = marks_of(s, id)?;
    s.note(format!("{which}: {found:?}"));
    let wanted = format!("{NAMESPACE}: {data}");
    ensure(found.contains(&wanted), || {
        format!("{which} does not have the Application Specific Information written")
    })
}

/// Where the mark of the policies can go, past the one instance in a
/// *Create* the table of attributes measures: what the package
/// `kmipkit-agility` writes, and where a server may lose it.
fn marks(s: &mut Session) {
    s.check(
        AREA,
        "Application Specific Information: two instances in one Create",
        "two namespaces",
        "Create (AES-256, two Application Specific Information); Get Attributes",
        |s| {
            let other = Attribute::ApplicationSpecificInformation(ApplicationSpecificInformation {
                namespace: "kmipkit-verify".into(),
                data: Some("the program's".into()),
            });
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(256)
                        .usage(cipher_usage())
                        .attribute(mark("one"))
                        .attribute(other)
                })?
                .unique_identifier;
            s.track(&id);
            let found = marks_of(s, &id)?;
            s.note(format!("{found:?}"));
            ensure(
                found.contains(&format!("{NAMESPACE}: one"))
                    && found.contains(&"kmipkit-verify: the program's".to_string()),
                || "the key does not have both instances".into(),
            )
        },
    );
    s.check(
        AREA,
        "Application Specific Information: 1024 characters of Application Data",
        "a JSON text of 1024 characters",
        "Create (AES-256, Application Specific Information); Get Attributes",
        |s| {
            let data = format!("{{\"policies\":[],\"pad\":\"{}\"}}", "x".repeat(1024 - 24));
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(256)
                        .usage(cipher_usage())
                        .attribute(mark(&data))
                })?
                .unique_identifier;
            s.track(&id);
            let found = marks_of(s, &id)?;
            ensure(found.contains(&format!("{NAMESPACE}: {data}")), || {
                format!(
                    "the Application Data read back is not the one written: {:?}",
                    found.iter().map(String::len).collect::<Vec<_>>()
                )
            })
        },
    );
    s.check(
        AREA,
        "Application Specific Information: in the common attributes of Create Key Pair",
        "RSA-2048",
        "Create Key Pair (Application Specific Information in the common attributes); Get Attributes of both keys",
        |s| {
            let name = s.name();
            let request = CreateKeyPairRequest {
                common_attributes: Some(vec![
                    Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
                    Attribute::CryptographicLength(2048),
                    mark("pair"),
                ]),
                private_key_attributes: Some(vec![
                    Attribute::Name(Name::new(format!("{name}-private"))),
                    Attribute::CryptographicUsageMask(spec::CryptographicUsageMask::SIGN),
                ]),
                public_key_attributes: Some(vec![
                    Attribute::Name(Name::new(format!("{name}-public"))),
                    Attribute::CryptographicUsageMask(spec::CryptographicUsageMask::VERIFY),
                ]),
                ..CreateKeyPairRequest::default()
            };
            let pair = s.send("Create Key Pair", &request)?;
            s.track(&pair.public_key_unique_identifier);
            s.track(&pair.private_key_unique_identifier);
            has_mark(s, &pair.private_key_unique_identifier, "pair", "the private key")?;
            has_mark(s, &pair.public_key_unique_identifier, "pair", "the public key")
        },
    );
    s.check(
        AREA,
        "Application Specific Information: kept by Register",
        "an AES-256 key",
        "Register (Symmetric Key, Application Specific Information); Get Attributes",
        |s| {
            let material = kit::bytes(7, 32);
            let id = kit::register(
                s,
                kmipkit::protocol::objects::ManagedObject::SymmetricKey(
                    kmipkit::protocol::objects::KeyBlock::raw(
                        material,
                        CryptographicAlgorithm::Aes,
                        256,
                    ),
                ),
                vec![
                    Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
                    Attribute::CryptographicLength(256),
                    Attribute::CryptographicUsageMask(cipher_usage()),
                    mark("registered"),
                ],
            )?;
            has_mark(s, &id, "registered", "the key")
        },
    );
    s.check(
        AREA,
        "Application Specific Information: Re-key gives it to the new key",
        "an Active AES key with one",
        "Create (Application Specific Information); Activate; Re-key; Get Attributes of the new key",
        |s| {
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(256)
                        .usage(cipher_usage())
                        .attribute(mark("rotated"))
                })?
                .unique_identifier;
            s.track(&id);
            kit::activate(s, &id)?;
            let new = kit::re_key(s, &id, |_| ())?;
            // 3.0 Table 57 (and 2.1 §4.4): set implicitly by Re-key, Re-key
            // Key Pair and Re-certify.
            has_mark(s, &new, "rotated", "the new key")
        },
    );
}
