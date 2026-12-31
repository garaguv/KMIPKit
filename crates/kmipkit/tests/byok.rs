//! Bring your own key (`kmipkit::byok`) against the fake server, which wraps
//! for real (`fake/wrapping.rs`): what comes out is opened as each cloud
//! opens it, with OpenSSL, and compared with the key.

mod certificates;
mod fake;
mod servers;

use fake::line::{Change, How, Line};
use fake::wrapping::{CLOUD_KEY, Wraps, ciphertext, unwrap_as_cloud};
use fake::{FakeServer, KeepsKeys, Shared};
use kmipkit::byok::{self, Cloud};
use kmipkit::client::Retry;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, CryptographicDomainParameters, Name};
use kmipkit::protocol::message::{RequestBatchItem, ResponseBatchItem};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{
    CryptographicAlgorithm as Algorithm, CryptographicUsageMask, KeyFormatType, Operation,
    RecommendedCurve, ResultReason, State, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version};
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;

const KEK_ID: &str = "https://contoso.vault.azure.net/keys/KEKforBYOK/0123456789abcdef";
const AZURE: Cloud<'static> = Cloud::Azure { kek_id: KEK_ID };

fn rsa(bits: u32) -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap()
}

fn ec(curve: Nid) -> PKey<Private> {
    let group = EcGroup::from_curve_name(curve).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn wrapping_key() -> Vec<u8> {
    CLOUD_KEY.public_key_to_pem().unwrap()
}

fn connected(version: Version) -> (Client, Shared) {
    let shared = Shared::new(&[version]);
    (Client::over(shared.clone(), version), shared)
}

/// A client of the server of `line` that opens another connection after one is lost.
fn over_tls(
    certificates: &certificates::Certificates,
    line: &Line,
    version: Version,
    retry: Retry,
) -> Client {
    Client::builder("localhost")
        .port(servers::serve_line(certificates, line))
        .tls(certificates.config())
        .version(version)
        .request_hook(line.once_closed())
        .retry(retry)
        .connect()
        .unwrap()
}

fn sent(line: &Line) -> Vec<Operation> {
    let sent = line.sent.lock().unwrap();
    let operation = |item: &RequestBatchItem| item.operation.known().unwrap();
    (sent
        .iter()
        .map(|message| operation(&message.batch_items[0])))
    .collect()
}

/// Registers a key and gives its identifier and its bytes.
fn registered(
    client: &mut Client,
    algorithm: Algorithm,
    bits: i32,
    key: Option<&PKey<Private>>,
    curve: Option<RecommendedCurve>,
) -> (String, Vec<u8>) {
    let (format, bytes) = match key {
        Some(key) => (KeyFormatType::Pkcs8, key.private_key_to_pkcs8().unwrap()),
        None => {
            let mut bytes = vec![0; bits as usize / 8];
            openssl::rand::rand_bytes(&mut bytes).unwrap();
            (KeyFormatType::Raw, bytes)
        }
    };
    let block = KeyBlock::new(format, bytes.clone())
        .cryptographic_algorithm(algorithm)
        .cryptographic_length(bits);
    let object = match key {
        Some(_) => ManagedObject::PrivateKey(block),
        None => ManagedObject::SymmetricKey(block),
    };
    let mut call = client
        .register(object)
        .attribute(Attribute::CryptographicAlgorithm(algorithm.into()))
        .attribute(Attribute::CryptographicLength(bits))
        .usage(CryptographicUsageMask::SIGN);
    if let Some(curve) = curve {
        call = call.attribute(Attribute::CryptographicDomainParameters(
            CryptographicDomainParameters {
                recommended_curve: Some(curve.into()),
                ..Default::default()
            },
        ));
    }
    let id = call.send().unwrap().unique_identifier.to_string();
    (id, bytes)
}

fn aes(client: &mut Client) -> (String, Vec<u8>) {
    registered(client, Algorithm::Aes, 256, None, None)
}

#[test]
fn each_cloud_opens_each_key_it_takes() {
    let p256 = ec(Nid::X9_62_PRIME256V1);
    let p384 = ec(Nid::SECP384R1);
    let p521 = ec(Nid::SECP521R1);
    let k256 = ec(Nid::SECP256K1);
    let ed25519 = PKey::generate_ed25519().unwrap();
    let (rsa2048, rsa4096) = (rsa(2048), rsa(4096));
    use RecommendedCurve as C;
    let (aws, azure, google) = (true, true, true);
    let no = false;
    #[rustfmt::skip]
    let keys = [
        (Algorithm::Aes, 128, None, None, [no, azure, google]),
        (Algorithm::Aes, 192, None, None, [no, azure, no]),
        (Algorithm::Aes, 256, None, None, [aws, azure, google]),
        (Algorithm::TripleDes, 192, None, None, [no, no, no]),
        (Algorithm::HmacSha1, 160, None, None, [no, no, google]),
        (Algorithm::HmacSha224, 224, None, None, [aws, no, google]),
        (Algorithm::HmacSha256, 128, None, None, [no, no, no]),
        (Algorithm::HmacSha256, 256, None, None, [aws, no, google]),
        (Algorithm::HmacSha384, 512, None, None, [aws, no, no]),
        (Algorithm::HmacSha512, 1024, None, None, [aws, no, no]),
        (Algorithm::HmacSha512, 2048, None, None, [no, no, no]),
        (Algorithm::Rsa, 2048, Some(&rsa2048), None, [aws, azure, google]),
        (Algorithm::Rsa, 4096, Some(&rsa4096), None, [aws, azure, google]),
        (Algorithm::Rsa, 1024, Some(&rsa2048), None, [no, no, no]),
        (Algorithm::Ec, 256, Some(&p256), None, [aws, azure, google]),
        (Algorithm::Ecdsa, 256, Some(&p256), Some(C::P256), [aws, azure, google]),
        (Algorithm::Ecdsa, 384, Some(&p384), Some(C::P384), [aws, azure, google]),
        (Algorithm::Ecdsa, 521, Some(&p521), Some(C::P521), [aws, azure, no]),
        (Algorithm::Ec, 256, Some(&k256), Some(C::Secp256k1), [aws, azure, google]),
        (Algorithm::Ec, 256, Some(&p256), Some(C::Brainpoolp256r1), [no, no, no]),
        (Algorithm::Ed25519, 256, Some(&ed25519), None, [aws, no, google]),
        // Its two halves, as some libraries keep it.
        (Algorithm::Ed25519, 512, Some(&ed25519), None, [aws, no, google]),
    ];
    for &version in Version::ALL {
        let (mut client, shared) = connected(version);
        for (algorithm, bits, key, curve, takes) in &keys {
            let (id, bytes) = registered(&mut client, *algorithm, *bits, *key, *curve);
            let before = shared.0.lock().unwrap().live();
            for (cloud, takes) in [Cloud::Aws, AZURE, Cloud::Google].into_iter().zip(takes) {
                let case = format!("{algorithm:?} {bits} {curve:?} for {cloud:?}");
                let wrapped = byok::wrap(&mut client, &id, cloud, &wrapping_key());
                if *takes {
                    let wrapped = wrapped.unwrap_or_else(|error| panic!("{case}: {error}"));
                    let of_azure = cloud == AZURE;
                    let wrapped = match of_azure {
                        true => ciphertext(&wrapped),
                        false => wrapped,
                    };
                    let direct = key.is_none() && !of_azure;
                    let opened = unwrap_as_cloud(of_azure, direct, &wrapped);
                    assert_eq!(opened, bytes, "{case}");
                } else {
                    let error = wrapped.expect_err(&case);
                    assert!(matches!(error, Error::Key(_)), "{case}: {error}");
                    assert!(!error.nothing_was_sent());
                    assert!(error.to_string().contains("does not import"), "{error}");
                }
                // Nothing is left, and the key is as it was.
                assert_eq!(shared.0.lock().unwrap().live(), before, "{case}");
            }
        }
    }
}

#[test]
fn the_blob_of_azure_is_the_one_it_publishes() {
    let (mut client, _shared) = connected(Version::V2_1);
    let (id, _) = aes(&mut client);
    let blob = byok::wrap(&mut client, &id, AZURE, &wrapping_key()).unwrap();
    let mut blob: serde_json::Value = serde_json::from_slice(&blob).unwrap();
    assert_eq!(blob["header"]["kid"], KEK_ID);
    let generator = blob["generator"].as_str().unwrap();
    assert!(generator.starts_with("KMIPKit "), "{generator}");
    // The three values its example has as a description.
    blob["header"]["kid"] = "<kek-key-id>".into();
    blob["ciphertext"] = "BASE64URL(<ciphertext>)".into();
    blob["generator"] = "BYOK tool name and version; source HSM name and firmware version".into();
    let published = include_str!("data/azure-key-transfer-blob.json");
    let published: serde_json::Value = serde_json::from_str(published).unwrap();
    assert_eq!(blob, published);
}

#[test]
fn a_wrapping_key_that_is_not_of_the_cloud_is_refused_before_anything_is_sent() {
    let (mut client, shared) = connected(Version::V2_1);
    let p256 = ec(Nid::X9_62_PRIME256V1).public_key_to_pem().unwrap();
    let short = rsa(2048).public_key_to_der().unwrap();
    let private = CLOUD_KEY.private_key_to_pem_pkcs8().unwrap();
    let base64 = openssl::base64::encode_block(&CLOUD_KEY.public_key_to_der().unwrap());
    let good = wrapping_key();
    let id = |kek_id| Cloud::Azure { kek_id };
    let v = "https://v.vault.azure.net";
    let (no_version, quoted, http) = (
        format!("{v}/keys/k"),
        format!("{v}/keys/k/1\",\"x\":\"2"),
        "http://v.vault.azure.net/keys/k/1",
    );
    #[rustfmt::skip]
    let cases: [(Cloud<'_>, &[u8], &str); 9] = [
        (Cloud::Aws, &p256, "RSA keys of 2048, 3072 or 4096"),
        (Cloud::Google, &short, "RSA keys of 3072 or 4096"),
        (Cloud::Aws, &private, "not a public key"),
        (Cloud::Aws, base64.as_bytes(), "base64"),
        (Cloud::Aws, b"", "not a public key"),
        (id(""), &good, "key exchange key"),
        (id(&no_version), &good, "key exchange key"),
        (id(&quoted), &good, "key exchange key"),
        (id(http), &good, "key exchange key"),
    ];
    for (cloud, key, says) in cases {
        let error = byok::wrap(&mut client, "any", cloud, key).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
        assert!(error.to_string().contains(says), "{error}");
        assert!(error.nothing_was_sent(), "{error}");
    }
    assert_eq!(shared.0.lock().unwrap().received.len(), 0);
}

/// A server that does not wrap as it is asked is an error that says so, and
/// never the key.
#[test]
fn what_the_kms_does_not_wrap_is_never_given() {
    let cases = [
        (Wraps::InClear, "without wrapping it"),
        (Wraps::WithoutEncodingOption, "No Encoding"),
        (Wraps::InStructure, "bytes are not a key of this length"),
        (Wraps::OnlyWithAes, "RSA public key"),
        (Wraps::WithAnotherKey, "kkk...`, of 208 characters, not"),
    ];
    for (wraps, says) in cases {
        for cloud in [Cloud::Aws, AZURE] {
            // RSA hides how long what it wrapped was: a server that says that
            // it wrapped the key alone, and did not, is seen only with AES.
            if wraps == Wraps::InStructure && cloud == Cloud::Aws {
                continue;
            }
            let (mut client, shared) = connected(Version::V2_1);
            let (id, bytes) = aes(&mut client);
            shared.0.lock().unwrap().wraps = wraps;
            let error = byok::wrap(&mut client, &id, cloud, &wrapping_key()).unwrap_err();
            assert!(matches!(error, Error::Interrupted(_)), "{error:?}");
            let text = format!("{error} {} {error:?}", error.hint().unwrap());
            assert!(text.contains(says), "{text}");
            assert!(
                !text.contains(&format!("{:?}", &bytes[..8])[1..20]),
                "{text}"
            );
            assert_eq!(shared.0.lock().unwrap().stored(), 1, "{wraps:?}");
            let kind = match wraps {
                Wraps::OnlyWithAes => ErrorKind::Server,
                _ => ErrorKind::InvalidResponse,
            };
            assert_eq!(error.kind(), kind, "{error}");
        }
    }
}

/// The size of a private key is known by its curve, whatever length the server
/// says.
#[test]
fn too_few_bytes_are_not_a_private_key() {
    for (algorithm, curve) in [
        (Algorithm::Ed25519, None),
        (Algorithm::Ec, Some(RecommendedCurve::P256)),
        (Algorithm::Ec, Some(RecommendedCurve::P384)),
        (Algorithm::Ec, Some(RecommendedCurve::P521)),
    ] {
        let (mut client, shared) = connected(Version::V2_1);
        let short = KeyBlock::new(KeyFormatType::Pkcs8, vec![1; 8]);
        let mut call = client
            .register(ManagedObject::PrivateKey(short))
            .attribute(Attribute::CryptographicAlgorithm(algorithm.into()))
            .attribute(Attribute::CryptographicLength(0))
            .usage(CryptographicUsageMask::SIGN);
        if let Some(curve) = curve {
            let domain = CryptographicDomainParameters {
                recommended_curve: Some(curve.into()),
                ..Default::default()
            };
            call = call.attribute(Attribute::CryptographicDomainParameters(domain));
        }
        let id = call.send().unwrap().unique_identifier.to_string();
        let error = byok::wrap(&mut client, &id, Cloud::Aws, &wrapping_key()).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("16 bytes are not a key"), "{text}");
        assert_eq!(shared.0.lock().unwrap().stored(), 1);
    }
}

#[test]
fn a_key_that_may_not_leave_is_an_error_that_says_why() {
    let (mut client, shared) = connected(Version::V2_1);
    let id = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .usage(CryptographicUsageMask::ENCRYPT)
        .attribute(Attribute::CryptographicAlgorithm(Algorithm::Aes.into()))
        .attribute(Attribute::Extractable(false))
        .send()
        .unwrap()
        .unique_identifier
        .to_string();
    let error = byok::wrap(&mut client, &id, Cloud::Aws, &wrapping_key()).unwrap_err();
    let Error::Server { reason, .. } = error.cause() else {
        panic!("{error:?}");
    };
    assert_eq!(*reason, Some(ResultReason::NotExtractable.into()));
    assert!(error.hint().unwrap().contains("Extractable"), "{error}");
    assert_eq!(shared.0.lock().unwrap().stored(), 1);

    let error = byok::wrap(&mut client, "none", Cloud::Aws, &wrapping_key()).unwrap_err();
    assert!(error.is_server(), "{error}");
}

/// The AES key that is used once is asked for *Extractable*, and if the KMS
/// lets it out no more for that, the error does not blame the user's key.
#[test]
fn a_kms_that_keeps_the_keys_it_makes() {
    for (keeps_keys, works) in [(KeepsKeys::ByDefault, true), (KeepsKeys::Always, false)] {
        let (mut client, shared) = connected(Version::V2_1);
        let (id, bytes) = aes(&mut client);
        shared.0.lock().unwrap().keeps_keys = keeps_keys;
        match byok::wrap(&mut client, &id, AZURE, &wrapping_key()) {
            Ok(blob) => {
                assert!(works);
                assert_eq!(unwrap_as_cloud(true, false, &ciphertext(&blob)), bytes);
            }
            Err(error) => {
                let hint = error.hint().unwrap();
                assert!(!works, "{error} {hint}");
                assert!(hint.contains("used once"), "{hint}");
                assert!(!hint.contains("make another key"), "{hint}");
            }
        }
        assert_eq!(shared.0.lock().unwrap().stored(), 1);
    }
}

/// Whatever operation fails, what was made is destroyed, unless destroying it
/// is what fails: then the error says what is left.
#[test]
fn an_error_in_the_middle_leaves_nothing_behind() {
    for (refused, left) in [
        (Operation::GetAttributes, 0),
        (Operation::Register, 0),
        (Operation::Create, 0),
        (Operation::Get, 0),
        (Operation::Destroy, 2),
        (Operation::Revoke, 2),
    ] {
        let (mut client, shared) = connected(Version::V2_1);
        let (id, _) = aes(&mut client);
        shared.0.lock().unwrap().refuses = vec![refused];
        let error = byok::wrap(&mut client, &id, AZURE, &wrapping_key()).unwrap_err();
        assert!(error.is_server(), "{refused:?}: {error}");
        let state = shared.0.lock().unwrap();
        assert_eq!(state.stored(), 1 + left, "{refused:?}");
        if left > 0 {
            let text = error.to_string();
            assert!(text.contains("still in the KMS"), "{text}");
            assert!(
                text.contains("`fake-2`") && text.contains("`fake-3`"),
                "{text}"
            );
        }
    }
}

/// An error of the wrapping keeps its reason when the destruction fails too.
#[test]
fn both_failures_are_said() {
    let (mut client, shared) = connected(Version::V2_1);
    let (id, _) = aes(&mut client);
    shared.0.lock().unwrap().refuses = vec![Operation::Get, Operation::Destroy];
    let error = byok::wrap(&mut client, &id, Cloud::Google, &wrapping_key()).unwrap_err();
    let text = error.to_string();
    assert!(text.contains("Get is not for you"), "{text}");
    assert!(text.contains("`fake-2` could not be destroyed"), "{text}");
}

/// Each request of a run that goes well, lost, refused or unreadable, one at a
/// time, those of the destruction too: what the error says that is left is what
/// the server has, and nothing that makes something is sent twice.
#[test]
fn what_is_left_is_what_the_server_has() {
    use Operation::{Activate, Create, Destroy, Get, GetAttributes, Register, Revoke};
    let certificates = certificates::Certificates::new();
    let twice = Retry::times(2)
        .delay(std::time::Duration::ZERO)
        .also([Register, Create, Activate]);
    let run = |cut: Option<(Operation, usize, How)>| {
        let line = Line::new(FakeServer::new(&[Version::V2_1]));
        let mut client = over_tls(&certificates, &line, Version::V2_1, twice.clone());
        let (id, _) = aes(&mut client);
        line.sent.lock().unwrap().clear();
        if let Some((at, spare, how)) = cut {
            line.cut(at, spare, how);
        }
        let ended = byok::wrap(&mut client, &id, AZURE, &wrapping_key());
        (line, id, ended)
    };
    let (line, _, good) = run(None);
    good.unwrap();
    let each = sent(&line);
    let mut hows = vec![How::LostAfter, How::LostBefore, How::Garbled, How::Empty];
    hows.push(How::Refuses(ResultReason::PermissionDenied, None));
    hows.push(How::LateAfter(1));
    for (at, operation) in each.iter().enumerate() {
        let spare = each[..at]
            .iter()
            .filter(|other| *other == operation)
            .count();
        for how in &hows {
            let said = format!("{operation:?} {spare} {how:?}");
            let (line, id, ended) = run(Some((*operation, spare, *how)));
            line.settle();
            let after = sent(&line);
            for once in [Register, Create] {
                assert!(
                    after.iter().filter(|other| **other == once).count() <= 1,
                    "{said}"
                );
            }
            let server = line.server.0.lock().unwrap();
            let mut there = server.identifiers();
            let gone = [State::Destroyed, State::DestroyedCompromised];
            there.retain(|other| *other != id && !gone.contains(&server.look(other).unwrap().1));
            assert!(server.identifiers().contains(&id), "{said}");
            let of = match ended {
                // Read again, or an answer that says little and is enough.
                Ok(_) => {
                    assert!(there.is_empty(), "{said}: {there:?}");
                    continue;
                }
                Err(Error::Interrupted(of)) => of,
                Err(error) => {
                    assert_eq!((at, *operation), (0, GetAttributes), "{said}: {error}");
                    assert!(there.is_empty(), "{said}");
                    continue;
                }
            };
            assert!(of.done.is_empty(), "{said}");
            assert_eq!(of.may_repeat, of.left.is_empty(), "{said}");
            for left in &of.left {
                let name = left.name.as_deref().unwrap();
                assert!(name.starts_with("kmipkit-byok-"), "{said}: {name}");
                // One that is not proved is told by its name alone.
                let proved = left.object.is_some();
                assert!(
                    proved || !left.sure || *operation == GetAttributes,
                    "{said}"
                );
                let known = left.object.as_ref().map(ToString::to_string).or_else(|| {
                    let wanted = Attribute::Name(Name::new(name));
                    let has = |other: &&String| server.look(other).unwrap().0.contains(&wanted);
                    there.iter().find(has).cloned()
                });
                match known {
                    Some(known) => there.retain(|other| *other != known),
                    None => assert!(!left.sure, "{said}"),
                }
            }
            assert!(there.is_empty(), "{said}: not told {there:?}, {of:?}");
            if matches!(operation, Revoke | Destroy | Get) {
                assert_ne!(of.during, Register, "{said}");
            }
        }
    }
}

/// What a server says that it made and is another object is not touched, and an
/// object of the call whose answer was lost is looked for, and taken away.
#[test]
fn only_what_is_proved_is_destroyed() {
    let certificates = certificates::Certificates::new();
    // The server says that what it made is the first key it has: the one to wrap, or
    // another of the program.
    let its_own = |item: &mut ResponseBatchItem| {
        let mut fields = item.payload.iter_mut().flatten();
        let id = fields.find(|field| field.tag == Tag::UniqueIdentifier);
        match &mut id.unwrap().value {
            Value::TextString(id) | Value::Identifier(id) => *id = "fake-1".into(),
            _ => unreachable!(),
        }
    };
    for version in [Version::V2_1, Version::V3_0] {
        for (at, keys) in [
            (Operation::Register, 1),
            (Operation::Create, 1),
            (Operation::Create, 2),
        ] {
            let line = Line::new(FakeServer::new(&[version]));
            let mut client = Client::over(line.clone(), version);
            let id = (0..keys).map(|_| aes(&mut client).0).last().unwrap();
            line.cut(at, 0, How::Changes(Change(its_own)));
            let error = byok::wrap(&mut client, &id, AZURE, &wrapping_key()).unwrap_err();
            let Error::Interrupted(of) = &error else {
                panic!("{error}");
            };
            assert_eq!(of.during, Operation::GetAttributes, "{error}");
            let [left] = &of.left[..] else {
                panic!("{of:?}");
            };
            assert!(left.sure && left.object.is_none(), "{left:?}");
            assert!(left.why.contains("fake-1"), "{left:?}");
            let given = "the object of the program";
            assert_eq!(left.why.contains(given), keys == 1, "{left:?}");
            assert!(!of.may_repeat && error.to_string().contains("was not touched"));
            let end = "Look for it by its name";
            assert!(of.message.ends_with(end), "{error}");
            let state = line.server.0.lock().unwrap();
            assert_eq!(state.look("fake-1").unwrap().1, State::PreActive);
            // Those of the program, and the one that the server misnamed.
            assert_eq!(state.stored(), keys + 1);

            // Its answer lost: found by its name, unless another has it too.
            for found in [1, 2] {
                let line = Line::new(FakeServer::new(&[version]));
                let mut client = over_tls(&certificates, &line, version, Retry::never());
                let (id, _) = aes(&mut client);
                line.cut(at, 0, How::LostAfter);
                if found == 2 {
                    let two = |item: &mut ResponseBatchItem| {
                        let fields = item.payload.as_mut().unwrap();
                        fields[0].value = Value::Integer(2);
                        let mut another = fields[1].clone();
                        match &mut another.value {
                            Value::TextString(id) | Value::Identifier(id) => id.push('0'),
                            _ => unreachable!(),
                        }
                        fields.insert(1, another);
                    };
                    line.cut(Operation::Locate, 0, How::Changes(Change(two)));
                }
                let error = byok::wrap(&mut client, &id, AZURE, &wrapping_key()).unwrap_err();
                let Error::Interrupted(of) = error else {
                    panic!("{error}");
                };
                assert_eq!(of.during, at);
                let stored = line.server.0.lock().unwrap().stored();
                match found {
                    1 => assert!(of.left.is_empty() && of.may_repeat && stored == 1, "{of:?}"),
                    _ => {
                        assert!(
                            of.left.len() == 1 && !of.left[0].sure && stored == 2,
                            "{of:?}"
                        );
                    }
                }
            }
        }
    }
}

/// A KMS that does not say the name, the type or the state of what it makes: the key is
/// not given, and what is left is told and not touched.
#[test]
fn a_kms_that_does_not_say_what_it_made() {
    for (hidden, during, left_of, known) in [
        (Tag::Name, Operation::GetAttributes, 1, false),
        (Tag::State, Operation::GetAttributes, 2, true),
    ] {
        let (mut client, shared) = connected(Version::V2_1);
        let (id, _) = aes(&mut client);
        shared.0.lock().unwrap().hides = vec![hidden];
        let error = byok::wrap(&mut client, &id, AZURE, &wrapping_key()).unwrap_err();
        let Error::Interrupted(of) = &error else {
            panic!("{error}");
        };
        assert_eq!((of.during, of.left.len()), (during, left_of), "{error}");
        assert!(!of.may_repeat, "{error}");
        let told = |left: &kmipkit::client::Left| left.sure && left.object.is_some() == known;
        assert!(of.left.iter().all(told), "{of:?}");
        assert_eq!(shared.0.lock().unwrap().stored(), 1 + left_of);
    }
}

/// Another program changes the state between the reading and the *Destroy*: it is
/// read once more. And over KMIP 3.0 no reason is given to *Deactivate*.
#[test]
fn what_was_made_is_destroyed_in_the_state_it_is() {
    for version in [Version::V2_1, Version::V3_0] {
        let line = Line::new(FakeServer::new(&[version]));
        let mut client = Client::over(line.clone(), version);
        let (id, _) = aes(&mut client);
        line.sent.lock().unwrap().clear();
        let ends = match version {
            Version::V3_0 => Operation::Deactivate,
            _ => Operation::Revoke,
        };
        let refused = How::Refuses(ResultReason::WrongKeyLifecycleState, Some(ends));
        line.cut(ends, 0, refused);
        byok::wrap(&mut client, &id, Cloud::Aws, &wrapping_key()).unwrap();
        assert_eq!(line.server.0.lock().unwrap().stored(), 1);
        assert_eq!(line.sent(ends), 2);
        let sent = line.sent.lock().unwrap();
        let mut items = sent.iter().map(|message| &message.batch_items[0]);
        let request = &items.find(|item| item.operation == ends).unwrap().payload;
        let reason = |field: &Ttlv| field.tag == Tag::DeactivationReason;
        assert!(!request.iter().any(reason));
        assert_eq!(request.len(), if version == Version::V3_0 { 1 } else { 2 });
    }
}

/// The answer of what takes it out of use is lost: it is destroyed all the same if it is
/// seen *Deactivated*, and the key is given; if it is not, nothing is asked for again.
#[test]
fn a_lost_end_of_use_does_not_keep_the_key() {
    let certificates = certificates::Certificates::new();
    for (version, ends) in [
        (Version::V2_1, Operation::Revoke),
        (Version::V3_0, Operation::Deactivate),
    ] {
        for (how, given) in [(How::LostAfter, true), (How::LostBefore, false)] {
            let line = Line::new(FakeServer::new(&[version]));
            let mut client = over_tls(&certificates, &line, version, Retry::never());
            let (id, _) = aes(&mut client);
            line.cut(ends, 0, how);
            let ended = byok::wrap(&mut client, &id, Cloud::Aws, &wrapping_key());
            assert_eq!(ended.is_ok(), given, "{version:?} {how:?} {ended:?}");
            let stored = line.server.0.lock().unwrap().stored();
            assert_eq!(stored, if given { 1 } else { 2 }, "{version:?} {how:?}");
            let sent = (line.sent(ends), line.sent(Operation::Destroy));
            assert_eq!(sent, (1, usize::from(given)), "{version:?} {how:?}");
        }
    }
}

/// Not found is not destroyed: another node may not have the object yet, or this
/// client may no longer be let see it; after a *Destroy* that was lost too, which may
/// not have arrived.
#[test]
fn what_is_not_found_is_told() {
    let certificates = certificates::Certificates::new();
    let refuses = |reason| How::Refuses(reason, None);
    let (items, object) = (ResultReason::ItemNotFound, ResultReason::ObjectNotFound);
    for version in [Version::V2_1, Version::V3_0] {
        for (cuts, left) in [
            (vec![(Operation::GetAttributes, 2, refuses(items))], true),
            (vec![(Operation::GetAttributes, 2, refuses(object))], true),
            (vec![(Operation::Destroy, 0, refuses(items))], true),
            (
                vec![
                    (Operation::GetAttributes, 3, refuses(items)),
                    (Operation::Destroy, 0, How::LostBefore),
                ],
                true,
            ),
            (
                vec![(
                    Operation::GetAttributes,
                    2,
                    refuses(ResultReason::ObjectDestroyed),
                )],
                false,
            ),
        ] {
            let line = Line::new(FakeServer::new(&[version]));
            let mut client = over_tls(&certificates, &line, version, Retry::never());
            let (id, _) = aes(&mut client);
            for (at, spare, how) in &cuts {
                line.cut(*at, *spare, *how);
            }
            let ended = byok::wrap(&mut client, &id, Cloud::Aws, &wrapping_key());
            if !left {
                assert!(ended.is_ok(), "{cuts:?}: {ended:?}");
                continue;
            }
            let error = ended.unwrap_err();
            assert!(
                error.to_string().contains("may still be in the KMS"),
                "{error}"
            );
            let Error::Interrupted(of) = error else {
                panic!("{cuts:?}");
            };
            assert!(!of.may_repeat && of.left.len() == 1, "{cuts:?} {of:?}");
            let left = &of.left[0];
            assert!(!left.sure && left.object.is_some(), "{left:?}");
            assert_eq!(line.server.0.lock().unwrap().stored(), 2);
        }
    }
}

/// The connection is closed between the look and what it was for: it is looked again.
#[test]
fn a_step_goes_on_the_connection_that_was_looked_at() {
    use Operation::{Destroy, GetAttributes};
    let certificates = certificates::Certificates::new();
    for (version, ends) in [
        (Version::V2_1, Operation::Revoke),
        (Version::V3_0, Operation::Deactivate),
    ] {
        for (closed, again) in [
            (
                (GetAttributes, 2),
                vec![GetAttributes, GetAttributes, ends, Destroy],
            ),
            ((ends, 0), vec![GetAttributes, ends, GetAttributes, Destroy]),
        ] {
            let line = Line::new(FakeServer::new(&[version]));
            let retry = Retry::times(3).delay(std::time::Duration::ZERO);
            let mut client = over_tls(&certificates, &line, version, retry);
            let (id, _) = aes(&mut client);
            line.cut(closed.0, closed.1, How::Closes);
            byok::wrap(&mut client, &id, Cloud::Aws, &wrapping_key()).unwrap();
            assert!(sent(&line).ends_with(&again), "{:?}", sent(&line));
            assert_eq!(line.server.0.lock().unwrap().stored(), 1);
        }
    }
}

/// A server that makes its keys Active refuses to activate them, and one that
/// does not say the curve of a key leaves its length to decide.
#[test]
fn servers_that_differ_are_no_obstacle() {
    let (mut client, shared) = connected(Version::V2_1);
    let key = ec(Nid::X9_62_PRIME256V1);
    let curve = Some(RecommendedCurve::P256);
    let (id, bytes) = registered(&mut client, Algorithm::Ec, 256, Some(&key), curve);
    {
        let mut state = shared.0.lock().unwrap();
        state.active_keys = true;
        state.hides = vec![Tag::CryptographicDomainParameters];
    }
    let wrapped = byok::wrap(&mut client, &id, Cloud::Aws, &wrapping_key()).unwrap();
    assert_eq!(unwrap_as_cloud(false, false, &wrapped), bytes);
    assert_eq!(shared.0.lock().unwrap().stored(), 1);

    // One of KMIP 3.0 that names the wrapping key with a Reference.
    let (mut client, shared) = connected(Version::V3_0);
    let (id, bytes) = aes(&mut client);
    shared.0.lock().unwrap().wraps = Wraps::SaysReference;
    let wrapped = byok::wrap(&mut client, &id, Cloud::Aws, &wrapping_key()).unwrap();
    assert_eq!(unwrap_as_cloud(false, true, &wrapped), bytes);
}

#[test]
fn the_example_runs() {
    let certificates = certificates::Certificates::new();
    let server = servers::serve(&certificates, 0);
    let printed = servers::run_example("byok", &certificates, server.port);
    assert!(printed.contains("384 bytes"), "{printed}");
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}

/// A server of KMIP 3.0 that names its objects by references, and takes
/// nothing else back.
#[test]
fn a_key_named_by_a_reference_is_wrapped() {
    let (mut client, shared) = connected(Version::V3_0);
    let (id, _) = aes(&mut client);
    shared.0.lock().unwrap().refers = true;
    for cloud in [Cloud::Aws, Cloud::Azure { kek_id: KEK_ID }] {
        let key = Identifier::Reference(id.clone());
        byok::wrap(&mut client, key, cloud, &wrapping_key()).unwrap();
    }
    let error = byok::wrap(
        &mut client,
        Identifier::placeholder(),
        Cloud::Aws,
        &wrapping_key(),
    );
    assert!(matches!(error, Err(Error::InvalidRequest(_))));
}

/// An EC key is looked at twice, and here the second time is refused.
#[test]
fn a_second_look_that_is_refused_does_not_say_that_nothing_was_sent() {
    let (mut client, _shared) = connected(Version::V2_1);
    let p256 = ec(Nid::X9_62_PRIME256V1);
    let curve = Some(RecommendedCurve::P256);
    let (id, _) = registered(&mut client, Algorithm::Ec, 256, Some(&p256), curve);
    for (spare, nothing_was_sent) in [(0, true), (1, false)] {
        let asked = std::sync::atomic::AtomicUsize::new(0);
        client.set_request_hook(move |_| {
            match asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < spare {
                true => kmipkit::client::Verdict::Send,
                false => kmipkit::client::Verdict::Refuse("not now".into()),
            }
        });
        let error = byok::wrap(&mut client, &id, Cloud::Aws, &wrapping_key()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Refused);
        assert_eq!(error.nothing_was_sent(), nothing_was_sent, "{error}");
    }
}
