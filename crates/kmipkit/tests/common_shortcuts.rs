//! The common tests of the calls that programs use most (`shortcut_...` of
//! `tests/common/cases.txt`), under the same name in every language
//! (docs/testing.md#the-common-tests); and the vectors of the RFCs that a call
//! refuses to make, against the same server.

mod cases;
mod certificates;
mod fake;
mod servers;

use std::sync::{Arc, Mutex};

use cases::{hex, rows};
use fake::Shared;
use kmipkit::client::{EncryptedData, WithAttributes};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::{KeyPurpose, WrapMode};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, Mask, ObjectType,
    RecommendedCurve, ResultReason, SecretDataType, Tag,
};
use kmipkit::{Client, Error, ErrorKind, Secret, Version};

type Usage = CryptographicUsageMask;

/// A client of the server that `words` say, in memory.
fn on(words: &str) -> (Client, Shared) {
    let server = fake::daily::server(words);
    let version = server.versions[0];
    let shared = Shared(Arc::new(Mutex::new(server)));
    (Client::over(Over(shared.clone(), None), version), shared)
}

fn sent(shared: &Shared) -> usize {
    shared.0.lock().unwrap().received.len()
}

/// The error is of `kind` and has the words of a line.
fn is_said(error: &Error, kind: ErrorKind, words: &str) {
    assert_eq!(error.kind(), kind, "{error}");
    let words = words.replace('_', " ");
    assert!(error.to_string().contains(&words), "{error}: {words}");
}

fn algorithm(name: &str) -> CryptographicAlgorithm {
    match name {
        "AES" => CryptographicAlgorithm::Aes,
        _ => CryptographicAlgorithm::ChaCha20Poly1305,
    }
}

fn a_key(client: &mut Client, of: CryptographicAlgorithm) -> Identifier {
    let call = client
        .create_symmetric_key(of, 256, KeyPurpose::Encrypt)
        .unwrap();
    call.active().send().unwrap().unique_identifier
}

fn encrypt(
    client: &mut Client,
    of: CryptographicAlgorithm,
    key: &Identifier,
    data: &[u8],
    with: Option<&[u8]>,
) -> Result<EncryptedData, Error> {
    let call = match of {
        CryptographicAlgorithm::Aes => client.encrypt_aes_gcm(key.clone(), data),
        _ => client.encrypt_chacha20_poly1305(key.clone(), data),
    };
    match with {
        Some(with) => call.additional_data(with).send(),
        None => call.send(),
    }
}

fn decrypt(
    client: &mut Client,
    of: CryptographicAlgorithm,
    encrypted: &EncryptedData,
    with: Option<&[u8]>,
) -> Result<Secret<Vec<u8>>, Error> {
    let call = match of {
        CryptographicAlgorithm::Aes => client.decrypt_aes_gcm(encrypted),
        _ => client.decrypt_chacha20_poly1305(encrypted),
    }?;
    match with {
        Some(with) => call.additional_data(with).send(),
        None => call.send(),
    }
}

#[test]
fn common_shortcut_data_in_one_call() {
    for row in rows("shortcut_data_in_one_call") {
        let of = algorithm(row[0]);
        // Not an algorithm of FIPS.
        if of != CryptographicAlgorithm::Aes && kmipkit::fips_state().in_use {
            continue;
        }
        let (mut client, _) = on("plain");
        let (key, other) = (a_key(&mut client, of), a_key(&mut client, of));
        let with = Some(b"for 42".as_slice());
        for text in [b"a text".as_slice(), b""] {
            let made = encrypt(&mut client, of, &key, text, with).unwrap();
            assert_eq!(made.key, key);
            let sizes = (made.iv.len(), made.data.len(), made.tag.len());
            assert_eq!(sizes, (12, text.len(), 16));
            let kept = EncryptedData::new(
                made.key.clone(),
                made.iv.clone(),
                made.data.clone(),
                made.tag.clone(),
            );
            assert_eq!(*decrypt(&mut client, of, &kept, with).unwrap(), text);
        }
        let made = encrypt(&mut client, of, &key, b"a text", with).unwrap();
        let changed = |change: fn(&mut EncryptedData)| {
            let mut made = made.clone();
            change(&mut made);
            made
        };
        let mut of_other = made.clone();
        of_other.key = other;
        let wrong = [
            (made.clone(), None),
            (made.clone(), Some(b"for 43".as_slice())),
            (changed(|made| made.data[0] ^= 1), with),
            (changed(|made| made.iv[0] ^= 1), with),
            (changed(|made| made.tag[0] ^= 1), with),
            (of_other, with),
        ];
        for (made, with) in wrong {
            let error = decrypt(&mut client, of, &made, with).unwrap_err();
            let Error::Server { reason, .. } = &error else {
                panic!("{error}");
            };
            assert_eq!(*reason, Some(ResultReason::CryptographicFailure.into()));
            let hint = error.hint().unwrap();
            assert!(hint.contains("have to be the same"), "{hint}");
        }
    }
}

#[test]
fn common_shortcut_data_of_a_vector() {
    for row in rows("shortcut_data_of_a_vector") {
        let of = algorithm(row[0]);
        if of != CryptographicAlgorithm::Aes && kmipkit::fips_state().in_use {
            continue;
        }
        let (mut client, _) = on("plain");
        let call = client.register_symmetric_key(of, hex(row[1]), Usage::DECRYPT);
        let key = call.unwrap().active().send().unwrap().unique_identifier;
        let encrypted = EncryptedData::new(key, hex(row[2]), hex(row[4]), hex(row[5]));
        let text = decrypt(&mut client, of, &encrypted, Some(&hex(row[3]))).unwrap();
        assert_eq!(*text, hex(row[6]));
    }
}

#[test]
fn common_shortcut_data_that_is_not_whole() {
    for row in rows("shortcut_data_that_is_not_whole") {
        if row[0] == "before" {
            let (mut client, shared) = on("plain");
            let [iv, tag] = [row[1], row[2]].map(|size| vec![1; size.parse().unwrap()]);
            let given = EncryptedData::new("a-key", iv, [1, 2, 3], tag);
            let error = client.decrypt_aes_gcm(&given).unwrap_err();
            is_said(&error, ErrorKind::InvalidRequest, row[3]);
            assert_eq!(sent(&shared), 0);
            continue;
        }
        let (mut client, _) = on(row[1]);
        let key = a_key(&mut client, CryptographicAlgorithm::Aes);
        let made = client.encrypt_aes_gcm(key, b"a text").send();
        let error = match row[0] {
            "decrypt" => (client.decrypt_aes_gcm(&made.unwrap()).unwrap().send()).unwrap_err(),
            _ => made.unwrap_err(),
        };
        is_said(&error, ErrorKind::InvalidResponse, row[2]);
    }
}

#[test]
fn common_shortcut_data_with_something_else_said() {
    for row in rows("shortcut_data_with_something_else_said") {
        let (mut client, shared) = on("plain");
        let cbc = || CryptographicParameters::aes_cbc_pkcs5(false);
        let error = if row[0] == "decrypt" {
            let given = EncryptedData::new("a-key", [1; 12], [1, 2, 3], [1; 16]);
            let call = client.decrypt_aes_gcm(&given).unwrap();
            let call = call.call(|call| match row[1] {
                "tag" => call.tag([1]),
                "nonce" => call.iv([1; 11]),
                "parameters" => call.parameters(cbc()),
                _ => call.first_part(),
            });
            call.send().unwrap_err()
        } else {
            let call = client.encrypt_aes_gcm("a-key", b"a text");
            let call = call.call(|call| match row[1] {
                "nonce" => call.iv([1; 12]),
                "parameters" => call.parameters(cbc()),
                _ => call.first_part(),
            });
            call.send().unwrap_err()
        };
        is_said(&error, ErrorKind::InvalidRequest, row[2]);
        assert_eq!(sent(&shared), 0);
    }
}

#[test]
fn common_shortcut_object_by_its_name() {
    for row in rows("shortcut_object_by_its_name") {
        let (mut client, _) = on(row[0]);
        let made: Vec<Identifier> = (0..row[1].parse().unwrap())
            .map(|_| {
                client
                    .create_aes_key(256, KeyPurpose::Encrypt)
                    .unwrap()
                    .name("the name")
                    .send()
            })
            .map(|made| made.unwrap().unique_identifier)
            .collect();
        let found = client.find_by_name("the name").send();
        if row[2] == "refused" {
            assert_eq!(found.unwrap_err().kind(), ErrorKind::InvalidResponse);
            continue;
        }
        let found = found.unwrap();
        assert_eq!(found.one, made.first().filter(|_| row[2] == "yes").cloned());
        assert_eq!(found.all.len().to_string(), row[3], "{row:?}");
    }
}

/// An archived object has its name too, and one with another name is not found.
#[test]
fn an_archived_object_is_found_by_its_name() {
    let (mut client, shared) = on("plain");
    let made = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .name("old")
        .send()
        .unwrap();
    let id = made.unique_identifier;
    let mut server = shared.0.lock().unwrap();
    server.archived.push(id.to_string());
    drop(server);
    let found = client.find_by_name("old").send().unwrap();
    assert_eq!(found.one, Some(id));
    assert!(client.find_by_name("ol").send().unwrap().all.is_empty());
}

fn hash(name: &str) -> Option<HashingAlgorithm> {
    match name {
        "-" => None,
        "SHA_1" => Some(HashingAlgorithm::Sha1),
        "SHA_512" => Some(HashingAlgorithm::Sha512),
        other => panic!("{other}"),
    }
}

/// The bytes of `secret`, in the server, to derive from.
fn to_derive_from(client: &mut Client, kind: SecretDataType, secret: Vec<u8>) -> Identifier {
    let secret = SecretData::new(kind, KeyBlock::opaque(secret));
    let call = client.register(ManagedObject::SecretData(secret));
    let call = call.usage(Usage::DERIVE_KEY).active();
    call.send().unwrap().unique_identifier
}

#[test]
fn common_shortcut_key_derived() {
    for row in rows("shortcut_key_derived") {
        let (mut client, _) = on("plain");
        let [secret, salt] = [row[1], row[2]].map(hex);
        let (length, hash) = (row[4].parse().unwrap(), hash(row[5]));
        let made = if row[0] == "hkdf" {
            let from = to_derive_from(&mut client, SecretDataType::Seed, secret);
            let info = hex(row[3]);
            client.derive_aes_key_hkdf(from, length, KeyPurpose::Encrypt, salt, info, hash)
        } else {
            let from = to_derive_from(&mut client, SecretDataType::Password, secret);
            let rounds = row[3].parse().ok();
            client.derive_aes_key_pbkdf2(from, length, KeyPurpose::Encrypt, salt, rounds, hash)
        };
        let id = made.unwrap().active().send().unwrap().unique_identifier;
        let encrypted = client
            .encrypt_aes_gcm(id.clone(), b"a text")
            .send()
            .unwrap();
        let text = client.decrypt_aes_gcm(&encrypted).unwrap().send().unwrap();
        assert_eq!(*text, b"a text");
        let key = client.get(id).send().unwrap().object;
        assert_eq!(key.key_bytes(), Some(&hex(row[6])[..]), "{row:?}");
    }
}

/// RFC 7914, section 11: its salt is of four bytes, and its first count is one,
/// which the call refuses. They are written over what it makes.
#[test]
fn pbkdf2_gives_the_keys_of_rfc_7914() {
    let long = "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56";
    let once = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc";
    for (password, salt, count, key) in [
        ("Password", "NaCl", 80_000, long),
        ("passwd", "salt", 1, once),
    ] {
        let (mut client, _) = on("plain");
        let password = password.as_bytes().to_vec();
        let from = to_derive_from(&mut client, SecretDataType::Password, password);
        let call =
            client.derive_aes_key_pbkdf2(from, 256, KeyPurpose::Encrypt, [0; 16], None, None);
        let call = call.unwrap().with(|request| {
            request.derivation_parameters.salt = Some(salt.as_bytes().to_vec());
            request.derivation_parameters.iteration_count = Some(count);
        });
        let id = call.send().unwrap().unique_identifier;
        let made = client.get(id).send().unwrap().object;
        assert_eq!(made.key_bytes(), Some(&hex(key)[..]));
    }
}

#[test]
fn common_shortcut_attributes_said_twice() {
    let (mut client, _) = on("plain");
    let (with, key) = two_keys(&mut client, false);
    let wrapped = client.get_wrapped_key(key, &with, None).send().unwrap();
    let call = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
    let from = call.usage(Usage::DERIVE_KEY).active().send().unwrap();
    let (from, encrypt) = (from.unique_identifier, KeyPurpose::Encrypt);
    let call = client.derive_aes_key_hkdf(from, 256, encrypt, b"", b"a", None);
    let call = call.unwrap().cryptographic_usage_mask(Usage::DECRYPT);
    let derived = call.active().send().unwrap().unique_identifier;
    let aes = CryptographicAlgorithm::Aes;
    let call = client.import_wrapped_key("an", aes, 128, wrapped, with, uses(), None);
    let call = call.unwrap().cryptographic_usage_mask(Usage::DECRYPT);
    let imported = call.active().send().unwrap().unique_identifier;
    let call = client.create_ec_key_pair(RecommendedCurve::P256, KeyPurpose::Sign);
    let pair = call.unwrap().activation_date(1).active().send().unwrap();
    for (id, mask) in [
        (derived, Some(Usage::DECRYPT)),
        (imported, Some(Usage::DECRYPT)),
        (pair.private_key_unique_identifier, None),
        (pair.public_key_unique_identifier, None),
    ] {
        let call = client.get_attributes(id);
        let call = call.attribute(Tag::CryptographicUsageMask);
        let says = call.attribute(Tag::ActivationDate).send().unwrap();
        let of = |tag| says.attributes.iter().filter(move |each| each.tag() == tag);
        assert_eq!(of(Tag::ActivationDate).count(), 1, "{says:?}");
        let masks: Vec<&Attribute> = of(Tag::CryptographicUsageMask).collect();
        assert_eq!(masks.len(), 1, "{says:?}");
        let wanted = mask.map(Attribute::CryptographicUsageMask);
        assert!(wanted.is_none_or(|mask| *masks[0] == mask), "{masks:?}");
    }
}

#[test]
fn common_shortcut_key_derived_refused() {
    for row in rows("shortcut_key_derived_refused") {
        let (mut client, shared) = on("plain");
        let salt = vec![7; row[1].parse().unwrap()];
        let length = row[3].parse().unwrap();
        let purpose = match row[4] {
            "encrypt" => KeyPurpose::Encrypt,
            "wrap" => KeyPurpose::Wrap,
            _ => KeyPurpose::Sign,
        };
        let hash = hash(row[5]);
        let made = match row[0] {
            "hkdf" => client.derive_aes_key_hkdf("a", length, purpose, salt, b"", hash),
            _ => {
                let rounds = row[2].parse().ok();
                client.derive_aes_key_pbkdf2("a", length, purpose, salt, rounds, hash)
            }
        };
        is_said(&made.unwrap_err(), ErrorKind::InvalidRequest, row[6]);
        assert_eq!(sent(&shared), 0);
    }
}

/// What the keys of these cases are for.
fn uses() -> Usage {
    Usage::ENCRYPT | Usage::DECRYPT
}

/// A key to wrap, without padding too if it is said, and one of the bytes 0 to 15 to
/// encrypt and decrypt.
fn two_keys(client: &mut Client, unpadded: bool) -> (Identifier, Identifier) {
    let mut call = client.create_aes_key(256, KeyPurpose::Wrap).unwrap();
    if unpadded {
        call = call.cryptographic_parameters(CryptographicParameters::aes_key_wrap(false));
    }
    let wrapping = call.active().send().unwrap().unique_identifier;
    let bytes: Vec<u8> = (0..16).collect();
    let call = client.register_symmetric_key(CryptographicAlgorithm::Aes, bytes, uses());
    let key = call.unwrap().active().send().unwrap().unique_identifier;
    (wrapping, key)
}

#[test]
fn common_shortcut_key_wrapped_with_another() {
    let ways = rows("shortcut_key_wrapped_with_another");
    for (words, row) in ["plain", "3.0"]
        .iter()
        .flat_map(|w| ways.iter().map(move |r| (w, r)))
    {
        let how = match row[0] {
            "0" => None,
            "1" => Some(WrapMode::Unpadded),
            _ => Some(WrapMode::OfTheKey),
        };
        let (mut client, _) = on(words);
        let (with, key) = two_keys(&mut client, row[0] == "1");
        let call = client.get_wrapped_key(key.clone(), with.clone(), how);
        let wrapped = call.send().unwrap();
        assert_eq!(wrapped.len(), 24);
        assert!(!wrapped.starts_with(&[0, 1, 2, 3]));
        let aes = CryptographicAlgorithm::Aes;
        let (bytes, by) = (wrapped.clone(), with.clone());
        let call = client.register_wrapped_key(aes, 128, bytes, by, uses(), how);
        let registered = call.unwrap().active().send().unwrap().unique_identifier;
        let call = client.import_wrapped_key("imported", aes, 128, wrapped, with, uses(), how);
        let imported = call.unwrap().active().send().unwrap().unique_identifier;
        assert_eq!(imported, "imported".into());
        for id in [registered.clone(), imported] {
            let object = client.get(id).send().unwrap().object;
            let bytes: Vec<u8> = (0..16).collect();
            assert_eq!(object.key_bytes(), Some(&bytes[..]));
            let block = object.key_block().unwrap();
            assert_eq!(block.cryptographic_algorithm, Some(aes.into()));
            assert_eq!(block.cryptographic_length, Some(128));
        }
        let call = client.encrypt_aes_gcm(registered, b"a text");
        let mut encrypted = call.send().unwrap();
        encrypted.key = key;
        let text = client.decrypt_aes_gcm(&encrypted).unwrap().send().unwrap();
        assert_eq!(&text[..], b"a text");
    }
}

#[test]
fn common_shortcut_key_that_is_not_wrapped() {
    for (words, said) in [
        ("in-clear", "without wrapping it"),
        ("another-key", "and not with"),
        ("another-way", "and not with AESKeyWrapPadding"),
        ("another-algorithm", "and not with AES"),
    ] {
        let (mut client, _) = on(words);
        let (with, key) = two_keys(&mut client, false);
        let error = client.get_wrapped_key(key, with, None).send().unwrap_err();
        is_said(&error, ErrorKind::InvalidResponse, said);
    }
    for row in rows("shortcut_key_that_is_not_wrapped") {
        let (mut client, shared) = on("plain");
        let wrapped = vec![9; row[1].parse().unwrap()];
        let usage = Usage::from_bits(row[2].parse().unwrap());
        let length = row[3].parse().unwrap();
        let aes = CryptographicAlgorithm::Aes;
        let kind = match row[4] {
            "Configuration" => ErrorKind::Configuration,
            _ => ErrorKind::InvalidRequest,
        };
        let made = client.register_wrapped_key(aes, length, wrapped.clone(), "a", usage, None);
        is_said(&made.unwrap_err(), kind, row[5]);
        let made = client.import_wrapped_key("an", aes, length, wrapped, "a", usage, None);
        is_said(&made.unwrap_err(), kind, row[5]);
        assert_eq!(sent(&shared), 0);
    }
}

#[test]
fn common_shortcut_certificate_of_a_request() {
    let rows = rows("shortcut_certificate_of_a_request");
    let of = |word: &str| -> Vec<&'static str> {
        let own = rows.iter().filter(|row| row[0] == word);
        own.map(|row| row[1]).collect()
    };
    let text = of("csr")[0];
    let der = openssl::base64::decode_block(text).unwrap();
    let lines: Vec<&str> = (0..text.len())
        .step_by(64)
        .map(|at| &text[at..text.len().min(at + 64)])
        .collect();
    let pem = |label: &str| {
        let label = label.replace('_', " ");
        let body = lines.join("\n");
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n").into_bytes()
    };
    let mut good: Vec<Vec<u8>> = of("label").into_iter().map(pem).collect();
    good.push(der.clone());
    for csr in &good {
        let (mut client, _) = on("plain");
        let made = client.certify_csr(csr).unwrap().send().unwrap();
        let certificate = client.get(made.unique_identifier).send().unwrap();
        assert_eq!(certificate.object_type, ObjectType::Certificate);
        assert_eq!(certificate.object.to_der().unwrap()[0], 0x30);
    }
    let mut bad: Vec<Vec<u8>> = of("not").into_iter().map(hex).collect();
    bad.push(good[0].repeat(2));
    bad.push([der, vec![0]].concat());
    for csr in bad {
        let (mut client, shared) = on("plain");
        let error = client.certify_csr(&csr).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
        assert_eq!(sent(&shared), 0);
    }
}

/// A connection of `Shared` that says what TLS agreed on.
struct Over(Shared, Option<kmipkit::transport::tls::TlsDetails>);

impl kmipkit::transport::Transport for Over {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
        self.0.exchange(request)
    }

    fn encoding(&self) -> Option<kmipkit::transport::Encoding> {
        Some(kmipkit::transport::Encoding::Ttlv)
    }

    fn tls_details(&self) -> Option<kmipkit::transport::tls::TlsDetails> {
        self.1.clone()
    }
}

fn over(words: &str, version: &str, group: Option<&str>) -> Client {
    let (_, shared) = on(words);
    let speaks = shared.0.lock().unwrap().versions[0];
    let mut details = kmipkit::transport::tls::TlsDetails::new(version);
    details.group = group.map(Into::into);
    Client::over(Over(shared, Some(details)), speaks)
}

#[test]
fn common_shortcut_ready_for_post_quantum() {
    let known = |word: &str| match word {
        "-" => None,
        word => Some(word == "yes"),
    };
    for row in rows("shortcut_ready_for_post_quantum") {
        let mut client = over(row[0], "TLSv1.3", Some("secp256r1"));
        let ready = client.post_quantum_readiness().unwrap();
        assert_eq!((ready.ready, ready.connection), (Some(false), Some(false)));
        assert_eq!(ready.server, known(row[1]), "{row:?}");
        assert_eq!(ready.encapsulation, known(row[2]), "{row:?}");
        let said = ready.to_string();
        assert!(said.starts_with("Not ready for post-quantum"), "{said}");
        assert!(said.contains(&row[3].replace('_', " ")), "{said}");
    }
}

/// What the connection says, and the answer of the whole when all is so or when
/// something is not known.
#[test]
fn a_server_is_ready_only_if_all_is_known() {
    let of = |server: &str, version: &str, group: Option<&str>, does: bool| {
        let (_, shared) = on(server);
        let mut client = over(server, version, group);
        if does {
            // The one that `Client::over` has, with Encapsulate and Decapsulate.
            shared.0.lock().unwrap().post_quantum = true;
            let speaks = shared.0.lock().unwrap().versions[0];
            let mut details = kmipkit::transport::tls::TlsDetails::new(version);
            details.group = group.map(Into::into);
            client = Client::over(Over(shared, Some(details)), speaks);
        }
        client.post_quantum_readiness().unwrap()
    };
    let hybrid = Some("X25519MLKEM768");
    let ready = of("3.0,safe", "TLSv1.3", hybrid, true);
    assert_eq!(ready.ready, Some(true), "{ready}");
    assert!(ready.explanation.starts_with("Ready for post-quantum. "));
    // The server says nothing of itself.
    let silent = of("3.0", "TLSv1.3", hybrid, true);
    assert_eq!((silent.ready, silent.server), (None, None));
    assert!(silent.explanation.starts_with("Not known whether"));
    // A group without a name here, none that was read, and none there was.
    for (version, group, connection) in [
        ("TLSv1.3", Some("0x11ee"), None),
        ("TLSv1.3", None, None),
        ("TLSv1.2", None, Some(false)),
        ("TLSv1.3", Some("SecP256r1MLKEM768"), Some(true)),
    ] {
        let ready = of("3.0,safe", version, group, true);
        assert_eq!(ready.connection, connection, "{version} {group:?}");
    }
    // A connection of the program that does not say.
    let (mut client, _) = on("3.0,safe");
    assert_eq!(client.post_quantum_readiness().unwrap().connection, None);
    assert_eq!(client.version(), Version::V3_0);
}

/// The asynchronous client has the same calls, over TLS.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_asynchronous_client_reads_the_same_answers() {
    let certificates = certificates::Certificates::new();
    let server = servers::serve(&certificates, 0);
    *server.state.lock().unwrap() = fake::daily::server("plain");
    let mut client = Client::builder("localhost")
        .port(server.port)
        .tls(certificates.config().groups("secp256r1"))
        .connect_async()
        .await
        .unwrap();
    let call = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
    let key = call.name("a key").active().send().await.unwrap();
    let key = key.unique_identifier;
    let found = client.find_by_name("a key").send().await.unwrap();
    assert_eq!(found.one, Some(key.clone()));
    let made = client
        .encrypt_aes_gcm(key, b"a text")
        .additional_data(b"for 42");
    let made = made.send().await.unwrap();
    let call = client.decrypt_aes_gcm(&made).unwrap();
    let text = call.additional_data(b"for 42").send().await.unwrap();
    assert_eq!(*text, b"a text");
    let ready = client.post_quantum_readiness().await.unwrap();
    assert_eq!(ready.connection, Some(false), "{ready}");
}
