//! Servers and files that say what they should not: each is told for what it is,
//! and nothing goes on as if it had not been said.

#[path = "../../kmipkit/tests/changing/mod.rs"]
mod changing;
mod keys;

use std::path::{Path, PathBuf};
use std::time::Duration;

use changing::{Changed, fields_of, find};
use keys::fake::Shared;
use keys::{active, connected, over};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Link, Name};
use kmipkit::protocol::message::{RequestMessage, ResponseMessage};
use kmipkit::protocol::objects::{Certificate, ManagedObject};
use kmipkit::protocol::operations::{AddAttributeRequest, KeyPurpose, RegisterRequest};
use kmipkit::spec::{
    BlockCipherMode, CertificateType, CryptographicAlgorithm, Enumeration, LinkType, ObjectType,
    Operation, State, Tag,
};
use kmipkit::transport::{self, Transport, listener::ListenerConfig};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Version};
use kmipkit_agility::{
    CentralServer, Encrypted, InventoryOptions, KeyError, Mode, OldKey, Policy, ReencryptOptions,
    RenewOptions, Renewed, RotateOptions, RotationProblemKind as Problem, Source, Store,
    WhenUnavailable, certificates, inventory, renew_certificate,
};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509NameBuilder};

/// Whether the first request is about the object `id`.
fn about(asked: &RequestMessage, id: &Identifier) -> bool {
    (asked.batch_items[0].payload.iter())
        .find(|field| field.tag == Tag::UniqueIdentifier)
        .is_some_and(
            |field| matches!(&field.value, Value::TextString(text) if id.to_string() == *text),
        )
}

/// Changes the attributes that the server says of an object.
fn attributes(answer: &mut ResponseMessage, change: impl FnOnce(&mut Vec<Ttlv>)) {
    if let Some(fields) = fields_of(answer, Operation::GetAttributes)
        && let Some(its) = find(fields, Tag::Attributes)
        && let Value::Structure(its) = &mut its.value
    {
        change(its);
    }
}

const V: Version = Version::V2_1;

/// An authority that has some certificates: `web` is one.
fn authority() -> Shared {
    let shared = Shared::new(&[V]);
    let mut server = shared.0.lock().unwrap();
    server.issues = true;
    server.stock_certificates(V);
    drop(server);
    shared
}

fn found(client: &mut Client, name: &str) -> kmipkit_agility::InventoryCertificate {
    let all = certificates(client, Duration::ZERO, InventoryOptions::default());
    let mut all = all.unwrap().certificates.into_iter();
    all.find(|one| one.names.iter().any(|own| own == name))
        .unwrap()
}

fn renew(
    client: &mut Client,
    old: &Identifier,
    options: RenewOptions,
) -> Result<Renewed, KeyError> {
    renew_certificate(client, old, &options)
}

/// The public key of a new pair.
fn new_pair(client: &mut Client) -> Identifier {
    let pair = client
        .create_key_pair(CryptographicAlgorithm::Ec, 256, KeyPurpose::Sign)
        .unwrap()
        .send();
    let public = pair.unwrap().public_key_unique_identifier;
    client.activate(&public).send().unwrap();
    public
}

fn add(client: &mut Client, id: &Identifier, attribute: Attribute) {
    let request = AddAttributeRequest {
        unique_identifier: Some(id.clone()),
        new_attribute: attribute,
    };
    client.send(&request).unwrap();
}

fn register(client: &mut Client, name: &str, kind: CertificateType, value: Vec<u8>) -> Identifier {
    let request = RegisterRequest {
        object_type: ObjectType::Certificate.into(),
        attributes: vec![Attribute::Name(Name::new(name))],
        object: ManagedObject::Certificate(Certificate {
            certificate_type: kind.into(),
            certificate_value: value,
        }),
        protection_storage_masks: None,
    };
    client.send(&request).unwrap().unique_identifier
}

/// A certificate with an alternative name of each kind.
fn with_every_name() -> Vec<u8> {
    let key = PKey::generate_ed25519().unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", "every name").unwrap();
    let subject = subject.build();
    let mut made = X509::builder().unwrap();
    made.set_version(2).unwrap();
    made.set_subject_name(&subject).unwrap();
    made.set_issuer_name(&subject).unwrap();
    made.set_pubkey(&key).unwrap();
    let day = |days| openssl::asn1::Asn1Time::days_from_now(days).unwrap();
    made.set_not_before(&day(0)).unwrap();
    made.set_not_after(&day(90)).unwrap();
    let names = SubjectAlternativeName::new()
        .dns("www.example.com")
        .email("ops@example.com")
        .uri("https://example.com/")
        .ip("192.0.2.7")
        .ip("2001:db8::7")
        .build(&made.x509v3_context(None, None))
        .unwrap();
    made.append_extension(names).unwrap();
    made.sign(&key, MessageDigest::null()).unwrap();
    made.build().to_der().unwrap()
}

#[test]
fn a_certificate_says_its_names_and_what_it_is_not() {
    let shared = authority();
    let mut client = Client::over(shared, V);
    register(
        &mut client,
        "every",
        CertificateType::X509,
        with_every_name(),
    );
    register(&mut client, "pgp", CertificateType::Pgp, vec![1]);
    let every = found(&mut client, "every");
    let names = [
        "DNS:www.example.com",
        "email:ops@example.com",
        "URI:https://example.com/",
        "IP:192.0.2.7",
        "IP:2001:db8::7",
    ];
    assert_eq!(every.alternative_names, names, "{every:?}");
    let why = found(&mut client, "pgp").error.unwrap();
    assert!(why.contains("not X.509"), "{why}");
}

#[test]
fn a_renewal_that_answers_with_the_old_one_is_none() {
    let shared = authority();
    let old = found(&mut Client::over(shared.clone(), V), "web").unique_identifier;
    let same = Ttlv::new(Tag::UniqueIdentifier, Value::TextString(old.to_string()));
    let changed = Changed(
        shared,
        move |_: &RequestMessage, answer: &mut ResponseMessage| {
            if let Some(fields) = fields_of(answer, Operation::ReCertify) {
                *find(fields, Tag::UniqueIdentifier).unwrap() = same.clone();
            }
        },
    );
    let mut client = Client::over(changed, V);
    let renewed = renew(&mut client, &old, RenewOptions::default()).unwrap();
    assert_eq!(
        renewed.problems[0].kind,
        Problem::NotAsReplaced,
        "{renewed:?}"
    );
    let why = &renewed.problems[0].message;
    assert!(why.contains("which is the one to replace"), "{why}");
}

/// The state of the new certificate, said against KMIP, not said, and one that is
/// not in use: the names do not move.
#[test]
fn a_new_certificate_in_no_state_does_not_take_the_name() {
    let state = |state: State| Ttlv::new(Tag::State, Value::Enumeration(state.value()));
    for (says, kind, words) in [
        (
            Some(Ttlv::new(Tag::State, Value::Integer(2))),
            Problem::Unread,
            "cannot be read",
        ),
        (None, Problem::NotActive, "is not said"),
        (
            Some(state(State::Deactivated)),
            Problem::NotActive,
            "is Deactivated",
        ),
    ] {
        let shared = authority();
        let mut client = Client::over(shared.clone(), V);
        let old = found(&mut client, "web").unique_identifier;
        let public = new_pair(&mut client);
        let mut new = None;
        let changed = Changed(
            shared,
            move |asked: &RequestMessage, answer: &mut ResponseMessage| {
                if let Some(fields) = fields_of(answer, Operation::Certify)
                    && let Some(Value::TextString(id)) =
                        find(fields, Tag::UniqueIdentifier).map(|id| &id.value)
                {
                    new = Some(Identifier::from(id.as_str()));
                }
                if new.as_ref().is_some_and(|new| about(asked, new)) {
                    attributes(answer, |its| {
                        let had = its.len();
                        its.retain(|each| each.tag != Tag::State);
                        if its.len() < had {
                            its.extend(says.clone());
                        }
                    });
                }
            },
        );
        let mut client = Client::over(changed, V);
        let options = RenewOptions::default().public_key(public);
        let renewed = renew(&mut client, &old, options).unwrap();
        let told: Vec<_> = renewed
            .problems
            .iter()
            .map(|it| (it.kind, &it.message))
            .collect();
        assert!(
            told.iter()
                .any(|(its, why)| *its == kind && why.contains(words)),
            "{words}: {told:?}"
        );
        assert_eq!(renewed.replaced.names, ["web"], "{words}");
    }
}

/// Two certificates of the new key, or two with the name of a renewal: which one to
/// go on with is not guessed.
#[test]
fn two_renewals_at_once_are_not_chosen_between() {
    for by_key in [true, false] {
        let shared = authority();
        let mut client = Client::over(shared.clone(), V);
        let old = found(&mut client, "web").unique_identifier;
        let public = new_pair(&mut client);
        shared.0.lock().unwrap().repeats_names = true;
        for _ in 0..2 {
            let one = register(
                &mut client,
                "web-renewing",
                CertificateType::X509,
                with_every_name(),
            );
            client.activate(&one).send().unwrap();
            if by_key {
                let link = Link::new(LinkType::CertificateLink, one.to_string().as_str());
                add(&mut client, &public, link.to_attribute(V).unwrap());
            }
        }
        let options = RenewOptions::default().public_key(public);
        let before = shared.0.lock().unwrap().stored();
        let why = renew(&mut client, &old, options).unwrap_err();
        assert!(matches!(why, KeyError::Several { .. }), "{why:?}");
        assert!(why.to_string().contains("is not known"), "{why}");
        assert_eq!(shared.0.lock().unwrap().stored(), before);
    }
}

/// The new certificate says that it is of another public key than it was asked for.
#[test]
fn a_certificate_of_another_public_key_is_not_the_new_one() {
    let shared = authority();
    let mut client = Client::over(shared.clone(), V);
    let old = found(&mut client, "web").unique_identifier;
    let public = new_pair(&mut client);
    let of_old = old.clone();
    let changed = Changed(
        shared,
        move |asked: &RequestMessage, answer: &mut ResponseMessage| {
            if !about(asked, &of_old) {
                attributes(answer, |its| {
                    for link in its.iter_mut().filter(|each| each.tag == Tag::Link) {
                        let is_public = matches!(&link.value, Value::Structure(inside) if inside[0].value
                        == Value::Enumeration(LinkType::PublicKeyLink.value()));
                        if is_public && let Value::Structure(inside) = &mut link.value {
                            inside[1].value = Value::TextString("another".into());
                        }
                    }
                });
            }
        },
    );
    let mut client = Client::over(changed, V);
    let renewed = renew(
        &mut client,
        &old,
        RenewOptions::default().public_key(public),
    )
    .unwrap();
    let told = format!("{:?}", renewed.problems);
    assert!(
        told.contains("is of the public key another, not of"),
        "{told}"
    );
    assert_eq!(renewed.replaced.names, ["web"]);
}

/// What the server does not say, or says against KMIP, of the key that a rotation made.
#[test]
fn a_new_key_that_cannot_be_read_is_told() {
    type Change = fn(&mut Vec<Ttlv>);
    let changes: [(&str, Problem, Change); 3] = [
        ("does not say the state", Problem::Unread, |its| {
            its.retain(|each| each.tag != Tag::State);
        }),
        ("Cryptographic Length", Problem::Unread, |its| {
            for each in its
                .iter_mut()
                .filter(|each| each.tag == Tag::CryptographicLength)
            {
                each.value = Value::TextString("128".into());
            }
        }),
        ("Cryptographic Length", Problem::NotAsRecipe, |its| {
            for each in its
                .iter_mut()
                .filter(|each| each.tag == Tag::CryptographicLength)
            {
                each.value = Value::Integer(64);
            }
        }),
    ];
    for (words, kind, change) in changes {
        let (mut client, shared, guard) = connected(V);
        let old = active(&mut client, &guard, "dek", "a-key").unique_identifier;
        let changed = Changed(
            shared,
            move |asked: &RequestMessage, answer: &mut ResponseMessage| {
                if !about(asked, &old) {
                    attributes(answer, change);
                }
            },
        );
        let mut client = over(&guard, changed, V);
        let rotated = guard.rotate(&mut client, "dek", "a-key", RotateOptions::default());
        let rotated = rotated.unwrap();
        let told: Vec<_> = rotated
            .problems
            .iter()
            .map(|it| (it.kind, &it.message))
            .collect();
        assert!(
            told.iter()
                .any(|(its, why)| *its == kind && why.contains(words)),
            "{words}: {told:?}"
        );
    }
}

/// Whether the name of the replaced key went to the new one, if it cannot be read after.
#[test]
fn the_names_of_a_replaced_key_that_cannot_be_read_are_told() {
    let (mut client, shared, guard) = connected(V);
    let old = active(&mut client, &guard, "dek", "a-key").unique_identifier;
    let mut made = false;
    let changed = Changed(
        shared,
        move |asked: &RequestMessage, answer: &mut ResponseMessage| {
            made |= asked.batch_items[0].operation == Operation::ReKey;
            if made && about(asked, &old) {
                attributes(answer, |its| {
                    its.retain(|each| each.tag != Tag::Name);
                    its.push(Ttlv::new(Tag::Name, Value::Integer(1)));
                });
            }
        },
    );
    let mut client = over(&guard, changed, V);
    let rotated = guard.rotate(&mut client, "dek", "a-key", RotateOptions::default());
    let problems = rotated.unwrap().problems;
    let told = (problems.iter()).any(|it| {
        it.kind == Problem::Unread && it.message.contains("it may still be named [\"a-key\"]")
    });
    assert!(told, "{problems:?}");
}

/// A key just made that the server says is replaced already does not get the name.
#[test]
fn a_new_key_that_is_replaced_already_does_not_get_the_name() {
    let (mut client, shared, guard) = connected(V);
    let old = active(&mut client, &guard, "dek", "a-key").unique_identifier;
    guard.set_policy(keys::after());
    let link = Attribute::Link(Link::new(LinkType::ReplacementObjectLink, "another"));
    let link = link.encode(V).unwrap();
    let its = old.clone();
    let changed = Changed(
        shared,
        move |asked: &RequestMessage, answer: &mut ResponseMessage| {
            if !about(asked, &its) {
                attributes(answer, |its| its.push(link.clone()));
            }
        },
    );
    let migrated = guard.migrate(&mut over(&guard, changed, V), "dek", "a-key");
    let migrated = migrated.unwrap().unwrap();
    let told = (migrated.problems.iter())
        .any(|it| it.kind == Problem::NotLinked && it.message.contains("replaces it already"));
    assert!(told, "{:?}", migrated.problems);
    assert_eq!(guard.key(&mut client, "a-key").unwrap(), old);
}

/// Data whose old key gives no plaintext, or that the new one encrypts badly.
#[test]
fn a_re_encryption_is_looked_at_before_it_is_given() {
    let gcm = || CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::Gcm.into()),
        tag_length: Some(16),
        random_iv: Some(true),
        ..Default::default()
    };
    for (through, words) in [
        (true, "did not give what"),
        (false, "encrypted something else"),
    ] {
        let (mut client, shared, guard) = connected(V);
        shared.0.lock().unwrap().authenticates = true;
        let old = active(&mut client, &guard, "dek", "a-key").unique_identifier;
        let sent = client
            .encrypt(&old, *b"a text")
            .parameters(gcm())
            .send()
            .unwrap();
        let mut data = Encrypted::new(old.clone(), sent.data.unwrap().to_vec())
            .tag(sent.authenticated_encryption_tag.unwrap())
            .parameters(gcm());
        if let Some(iv) = sent.iv_counter_nonce {
            data = data.iv(iv);
        }
        guard.set_policy(keys::after());
        guard.migrate(&mut client, "dek", "a-key").unwrap().unwrap();
        let changed = Changed(
            shared,
            move |_: &RequestMessage, answer: &mut ResponseMessage| {
                let Some(fields) = fields_of(answer, Operation::Decrypt) else {
                    return;
                };
                if through {
                    fields.retain(|field| field.tag != Tag::Data);
                } else if let Some(data) = find(fields, Tag::Data) {
                    data.value = Value::ByteString(vec![0; 16]);
                }
            },
        );
        let mut client = over(&guard, changed, V);
        let options = ReencryptOptions::default()
            .through_the_client(through)
            .parameters(gcm())
            .old_key(OldKey::new(old).parameters(gcm()));
        let why = guard.reencrypt(&mut client, "dek", "a-key", &data, &options);
        let why = why.unwrap_err().to_string();
        assert!(why.contains(words), "{why}");
    }
}

#[test]
fn a_policy_of_yaml_that_is_more_than_yaml_needs_is_refused() {
    let many: String = (0..1025).map(|n| format!("k{n}: 1\n")).collect();
    let deep = "{a: ".repeat(8) + "1" + &"}".repeat(8);
    for (text, says) in [
        (
            "format: 1\nname: x\n? [a]\n: b\n".to_string(),
            "a key is a text",
        ),
        (format!("format: 1\nname: x\n{many}"), "at most 1024 items"),
        (format!("format: 1\nname: x\nrecipes: {deep}\n"), "nested"),
        ("---\n...\n".to_string(), "a policy is a mapping"),
        (String::new(), "empty"),
        ("format: 1\n---\nname: x\n".to_string(), "one document"),
        ("format: 1\nname: &a x\n".to_string(), "not allowed"),
        ("format: 1\nname: *a\n".to_string(), ""),
    ] {
        let why = Policy::from_yaml(&text).unwrap_err().to_string();
        assert!(why.contains(says), "{says}: {why}");
    }
}

#[test]
fn a_store_reads_opaque_objects_and_no_other() {
    let shared = Shared::new(&[V]);
    let mut client = Client::over(shared.clone(), V);
    let key = client
        .create_aes_key(128, KeyPurpose::Encrypt)
        .unwrap()
        .name("orders")
        .send()
        .unwrap();
    // It does not look at the type that it is asked for.
    shared.0.lock().unwrap().ignores_types = true;
    let connect = move || Ok(Client::over(shared.clone(), V));
    let store = Store::builder(Source::kmip(connect, ["orders"]))
        .when_unavailable(WhenUnavailable::Refuse)
        .build();
    let why = store.guard(Mode::Enforce).unwrap_err().to_string();
    assert!(why.contains("is not an Opaque Object"), "{why}");
    let kept = inventory(&mut client, InventoryOptions::default()).unwrap();
    assert_eq!(kept.keys[0].unique_identifier, key.unique_identifier);
}

fn folder(name: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("wrong-{name}"));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

/// A central server is not started with an assignment of what it cannot publish, and
/// says why it cannot.
#[test]
fn a_central_server_says_why_a_policy_is_not_published() {
    let authority = openssl_identity();
    let start = |folder: &Path| {
        let listener = ListenerConfig::new()
            .identity_pem(authority.0.clone(), authority.1.clone())
            .ca_pem(authority.0.clone());
        CentralServer::builder(folder, listener)
            .address("localhost:0")
            .start()
    };
    let policy = "format: 1\nname: orders\n";
    let clients = "format: 1\nclients:\n  - cn: client\n    policies: [orders]\n";
    for (files, says) in [
        (
            vec![
                ("one.yaml", policy.to_string()),
                ("two.yaml", policy.to_string()),
            ],
            "more than one file says it",
        ),
        (
            vec![("one.yaml", format!("{policy}rules: none\n"))],
            "one.yaml: ",
        ),
    ] {
        let folder = folder("published");
        for (name, text) in files {
            std::fs::write(folder.join(name), text).unwrap();
        }
        std::fs::write(folder.join("clients.yaml"), clients).unwrap();
        let why = start(&folder).map(drop).unwrap_err().to_string();
        assert!(why.contains(says), "{says}: {why}");
    }

    // What its history keeps is not the version of its journal: it is not published.
    let folder = folder("history");
    std::fs::write(folder.join("orders.yaml"), policy).unwrap();
    std::fs::write(folder.join("clients.yaml"), clients).unwrap();
    drop(start(&folder).unwrap());
    std::fs::remove_file(folder.join("orders.yaml")).unwrap();
    drop(start(&folder).unwrap()); // from the history
    let mut kept = Vec::new();
    files_of(&folder, &mut kept);
    kept.retain(|path| std::fs::read_to_string(path).is_ok_and(|text| text == policy));
    assert_eq!(kept.len(), 1, "{kept:?}");
    std::fs::write(&kept[0], "format: 1\nname: orders\nserial: 9\n").unwrap();
    let why = start(&folder).map(drop).unwrap_err().to_string();
    assert!(why.contains("orders"), "{why}");
}

fn files_of(folder: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => files_of(&path, found),
            false => found.push(path),
        }
    }
}

/// A certificate that signs itself, and its key, in PEM.
fn openssl_identity() -> (Vec<u8>, Vec<u8>) {
    let key = PKey::generate_ed25519().unwrap();
    let made = X509::from_der(&with_every_name()).unwrap();
    let mut own = X509::builder().unwrap();
    own.set_version(2).unwrap();
    own.set_subject_name(made.subject_name()).unwrap();
    own.set_issuer_name(made.subject_name()).unwrap();
    own.set_pubkey(&key).unwrap();
    own.set_not_before(made.not_before()).unwrap();
    own.set_not_after(made.not_after()).unwrap();
    own.sign(&key, MessageDigest::null()).unwrap();
    (
        own.build().to_pem().unwrap(),
        key.private_key_to_pem_pkcs8().unwrap(),
    )
}

/// What the error of a key says of its cause is what its cause says.
#[test]
fn the_source_of_an_error_is_that_of_the_client() {
    use std::error::Error as _;
    struct Gone;
    impl Transport for Gone {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset).into())
        }
    }
    let (_, _, guard) = connected(V);
    let mut client = over(&guard, Gone, V);
    let error = guard.key(&mut client, "a-key").unwrap_err();
    let KeyError::Client(cause) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(
        error.source().map(ToString::to_string),
        cause.source().map(ToString::to_string)
    );
    assert!(error.source().is_some());
}
