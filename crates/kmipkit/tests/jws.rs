//! Signing tokens (`kmipkit::jws`, docs/jwt.md) with keys of the fake server
//! whose signatures are real. The tokens are verified by josekit, from the
//! JWK Set alone.

mod certificates;
mod fake;
mod fips;
mod receiver;
mod servers;

use fake::Shared;
use josekit::jwk::JwkSet;
use kmipkit::byok;
use kmipkit::client::Verdict;
use kmipkit::envelope::Envelope;
use kmipkit::jws::{self, JwsKey};
use kmipkit::protocol::attributes::{Attribute, CryptographicDomainParameters, RevocationReason};
use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, ManagedObject};
use kmipkit::protocol::operations::{CreateKeyPairRequest, KeyPurpose};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::signing::SigningKey;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, KeyFormatType, Operation,
    RecommendedCurve, RevocationReasonCode, State,
};
use kmipkit::{Client, Error, Version};
use openssl::pkey::PKey;
use openssl::rsa::Rsa;

fn connected() -> (Client, Shared) {
    let shared = Shared::new(&[Version::V3_0]);
    let mut state = shared.0.lock().unwrap();
    (state.signs_tokens, state.authenticates) = (true, true);
    drop(state);
    (Client::over(shared.clone(), Version::V3_0), shared)
}

/// An Active pair: its private and its public key.
fn pair(client: &mut Client, attributes: Vec<Attribute>) -> (String, String) {
    let pair = client
        .send(&CreateKeyPairRequest::default().with(|made| {
            made.common_attributes = Some(attributes);
            made.private_key_attributes = Some(vec![Attribute::CryptographicUsageMask(
                CryptographicUsageMask::SIGN,
            )]);
            made.public_key_attributes = Some(vec![Attribute::CryptographicUsageMask(
                CryptographicUsageMask::VERIFY,
            )]);
        }))
        .unwrap();
    let private = pair.private_key_unique_identifier;
    client.activate(&private).send().unwrap();
    (
        private.to_string(),
        pair.public_key_unique_identifier.to_string(),
    )
}

fn rsa(bits: i32) -> Vec<Attribute> {
    vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Rsa.into()),
        Attribute::CryptographicLength(bits),
    ]
}

fn ec(curve: RecommendedCurve) -> Vec<Attribute> {
    vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ecdsa.into()),
        Attribute::CryptographicDomainParameters(CryptographicDomainParameters::curve(curve)),
    ]
}

fn of(algorithm: CryptographicAlgorithm) -> Vec<Attribute> {
    vec![Attribute::CryptographicAlgorithm(algorithm.into())]
}

fn base64url(bytes: &[u8]) -> String {
    let text = openssl::base64::encode_block(bytes);
    let text = text.replace('+', "-").replace('/', "_");
    text.trim_end_matches('=').to_string()
}

/// A token signed with `key`.
fn token(client: &mut Client, key: &JwsKey, private: &str) -> String {
    let header = format!(
        r#"{{"alg":"{}","typ":"JWT","kid":"{}"}}"#,
        key.algorithm(),
        key.kid()
    );
    let claims = br#"{"sub":"ana"}"#;
    let input = format!("{}.{}", base64url(header.as_bytes()), base64url(claims));
    let signature = key.sign(client, private, input.as_bytes()).unwrap();
    format!("{input}.{}", base64url(&signature))
}

fn accepted(jwks: &str, token: &str) -> bool {
    receiver::subject(jwks, token).as_deref() == Some("ana")
}

fn altered(token: &str) -> String {
    let forged = base64url(br#"{"sub":"eva"}"#);
    let parts: Vec<&str> = token.split('.').collect();
    [parts[0], &forged, parts[2]].join(".")
}

#[test]
fn another_library_verifies_every_algorithm() {
    use CryptographicAlgorithm as A;
    let (mut client, shared) = connected();
    let rsa = pair(&mut client, rsa(2048));
    let cases = [
        ("ES256", pair(&mut client, ec(RecommendedCurve::P256))),
        ("ES384", pair(&mut client, ec(RecommendedCurve::P384))),
        ("ES512", pair(&mut client, ec(RecommendedCurve::P521))),
        ("EdDSA", pair(&mut client, of(A::Ed25519))),
        ("EdDSA", pair(&mut client, of(A::Ed448))),
        ("RS256", rsa.clone()),
        ("RS384", rsa.clone()),
        ("RS512", rsa.clone()),
        ("PS256", rsa.clone()),
        ("PS384", rsa.clone()),
        ("PS512", rsa),
    ];
    for two_numbers in [false, true] {
        shared.0.lock().unwrap().ecdsa_as_two_numbers = two_numbers;
        for (algorithm, (private, public)) in &cases {
            // The key says it, except which of the six of RSA.
            let asked = algorithm[1..].starts_with('S').then_some(*algorithm);
            let key = JwsKey::read(&mut client, public, asked).unwrap();
            assert_eq!(key.algorithm(), *algorithm);
            let jwks = jws::jwk_set([&key]);
            let token = token(&mut client, &key, private);
            assert!(accepted(&jwks, &token), "{algorithm}: {token} {jwks}");
            assert!(!accepted(&jwks, &altered(&token)), "{algorithm}");
        }
    }
}

/// One in 128 has a number that DER writes with fewer bytes.
#[test]
fn an_ecdsa_signature_always_has_the_size_of_its_curve() {
    let (mut client, _) = connected();
    let (private, public) = pair(&mut client, ec(RecommendedCurve::P256));
    let key = JwsKey::read(&mut client, &public, None).unwrap();
    for round in 0..600_u32 {
        let signature = key.sign(&mut client, &private, &round.to_be_bytes());
        assert_eq!(signature.unwrap().len(), 64);
    }
}

#[test]
fn ml_dsa_signs_if_this_machine_can() {
    if !fake::post_quantum::available() || openssl::version::number() < 0x3050_0000 {
        eprintln!("SKIPPED: no OpenSSL 3.5");
        return;
    }
    let (mut client, _) = connected();
    let (private, public) = pair(&mut client, of(CryptographicAlgorithm::MlDsa65));
    let key = JwsKey::read(&mut client, &public, None).unwrap();
    assert_eq!(key.algorithm(), "ML-DSA-65");
    let start = r#"{"alg":"ML-DSA-65","kty":"AKP","pub":""#;
    assert!(key.jwk().starts_with(start), "{}", key.jwk());
    assert_eq!(key.jwk().matches(r#""alg":"#).count(), 1);
    let signature = key.sign(&mut client, &private, b"a.b").unwrap();
    assert_eq!(signature.len(), 3309);
}

fn hex(text: &str) -> Vec<u8> {
    let digits = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(digits).collect()
}

/// Registers the key `block` and gives its identifier.
fn registered(client: &mut Client, object: ManagedObject, usage: CryptographicUsageMask) -> String {
    let id = client.register(object).usage(usage).send().unwrap();
    client.activate(&id.unique_identifier).send().unwrap();
    id.unique_identifier.to_string()
}

fn public(client: &mut Client, block: KeyBlock) -> String {
    let object = ManagedObject::PublicKey(block);
    registered(client, object, CryptographicUsageMask::VERIFY)
}

/// The keys of the RFCs, registered: RS256 and EdDSA give the signature the
/// RFC has.
#[test]
fn common_jwt_vectors() {
    let (mut client, _) = connected();
    let mut signed = 0;
    for line in include_str!("../../../docs/jwt/vectors.txt").lines() {
        let words: Vec<&str> = line.split(' ').collect();
        if line.starts_with('#') || words[3] == "-" {
            continue;
        }
        let [_, algorithm, kid, private, spki, input, signature] = words[..] else {
            panic!("{line}");
        };
        let kind = match &algorithm[..2] {
            "RS" => CryptographicAlgorithm::Rsa,
            "ES" => CryptographicAlgorithm::Ecdsa,
            _ => CryptographicAlgorithm::Ed25519,
        };
        let block = |format, bytes: &str| {
            KeyBlock::new(format, hex(bytes))
                .cryptographic_algorithm(kind)
                .cryptographic_length(256)
        };
        let public = public(&mut client, block(KeyFormatType::X509, spki));
        let private = registered(
            &mut client,
            ManagedObject::PrivateKey(block(KeyFormatType::Pkcs8, private)),
            CryptographicUsageMask::SIGN,
        );
        let key = JwsKey::read(&mut client, &public, None).unwrap();
        assert_eq!((key.algorithm(), key.kid()), (algorithm, kid));
        let made = key.sign(&mut client, &private, input.as_bytes()).unwrap();
        if algorithm.starts_with("ES") {
            assert_ne!(base64url(&made), signature);
        } else {
            assert_eq!(base64url(&made), signature);
        }
        signed += 1;
    }
    assert_eq!(signed, 4);
}

#[test]
fn common_key_error_after_the_server_was_asked() {
    let (mut client, _) = connected();
    let secret = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    client.activate(&secret).send().unwrap();
    let envelope = Envelope::new(&secret);
    let data = envelope.seal(&mut client, b"data", b"").unwrap();
    let long = "a".repeat(1025);
    let read = JwsKey::read(&mut client, &secret, None).unwrap_err();
    let rewrapped = envelope
        .rewrap(&mut client, &data, long.as_str())
        .unwrap_err();
    let cloud = byok::Cloud::Aws;
    let wrapped = byok::wrap(&mut client, &secret, cloud, b"none").unwrap_err();
    let sealed = Envelope::new(long.as_str())
        .seal(&mut client, b"data", b"")
        .unwrap_err();
    for (error, nothing_was_sent) in [
        (read, false),
        (rewrapped, false),
        (wrapped, true),
        (sealed, true),
    ] {
        assert_eq!(error.kind(), kmipkit::ErrorKind::Configuration);
        assert_eq!(error.nothing_was_sent(), nothing_was_sent, "{error}");
    }
}

#[test]
fn common_later_request_refused() {
    let (mut client, _) = connected();
    let key = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    client.activate(&key).send().unwrap();
    let envelope = Envelope::new(&key);
    let data = envelope.seal(&mut client, b"data", b"").unwrap();
    client.set_request_hook(|message| match message.batch_items[0].operation.known() {
        Some(Operation::Destroy | Operation::Encrypt) => Verdict::Refuse("not now".into()),
        _ => Verdict::Send,
    });
    let rewrapped = envelope.rewrap(&mut client, &data, &key).unwrap_err();
    let reason = RevocationReason::new(RevocationReasonCode::Superseded);
    let retired = client.retire(&key, reason.clone()).send().unwrap_err();
    // Of the call, this is the first request.
    let first = client.retire(&key, reason).state(State::Deactivated);
    let first = first.send().unwrap_err();
    let destroyed = client.destroy(&key).send().unwrap_err();
    for (error, nothing_was_sent) in [
        (rewrapped, false),
        (retired, false),
        (first, true),
        (destroyed, true),
    ] {
        assert_eq!(error.kind(), kmipkit::ErrorKind::Refused);
        assert_eq!(error.nothing_was_sent(), nothing_was_sent, "{error}");
        assert!(matches!(error.cause(), Error::Refused(why) if why == "not now"));
        assert!(error.to_string().contains("not now"), "{error}");
        assert!(!error.hint().unwrap().contains("nothing"), "{error}");
    }
}

/// The JWK is the same in every format a server may answer with.
#[test]
fn every_format_of_a_public_key() {
    use CryptographicAlgorithm as A;
    let (mut client, _) = connected();
    let transparent = |format: KeyFormatType, material: KeyMaterial| {
        KeyBlock::new(format, vec![]).with(|made| {
            made.key_value = Some(KeyValue::Plain {
                key_material: material,
                attributes: Vec::new(),
            })
        })
    };
    let rsa = Rsa::generate(2048).unwrap();
    let rsa_spki = rsa.public_key_to_der().unwrap();
    let (_, p521) = pair(&mut client, ec(RecommendedCurve::P521));
    let p521_spki = client.get(p521.as_str()).send().unwrap().object;
    let p521_spki = p521_spki.key_bytes().unwrap().to_vec();
    let ed = PKey::generate_ed25519().unwrap();
    let ed_spki = ed.public_key_to_der().unwrap();
    let blocks = [
        vec![
            KeyBlock::new(KeyFormatType::X509, rsa_spki.clone()),
            KeyBlock::new(KeyFormatType::Pkcs8, rsa_spki),
            KeyBlock::new(KeyFormatType::Pkcs1, rsa.public_key_to_der_pkcs1().unwrap()),
            transparent(
                KeyFormatType::TransparentRsaPublicKey,
                KeyMaterial::TransparentRsaPublicKey {
                    // With the zero a Big Integer of KMIP has before it.
                    modulus: [vec![0], rsa.n().to_vec()].concat(),
                    public_exponent: rsa.e().to_vec(),
                },
            ),
        ],
        vec![
            KeyBlock::new(KeyFormatType::X509, p521_spki.clone()),
            transparent(
                KeyFormatType::TransparentEcPublicKey,
                KeyMaterial::TransparentEcPublicKey {
                    recommended_curve: RecommendedCurve::P521.into(),
                    q_string: p521_spki[p521_spki.len() - 133..].to_vec(),
                },
            ),
        ],
        vec![
            KeyBlock::new(KeyFormatType::X509, ed_spki),
            KeyBlock::raw(ed.raw_public_key().unwrap(), A::Ed25519, 256),
            // As Cosmian KMS 5.30.0 gives it, with a curve of its own.
            transparent(
                KeyFormatType::TransparentEcPublicKey,
                KeyMaterial::TransparentEcPublicKey {
                    recommended_curve: Enumerated::Unknown(0x8000_0001),
                    q_string: ed.raw_public_key().unwrap(),
                },
            )
            .cryptographic_algorithm(A::Ed25519),
        ],
    ];
    for same in blocks {
        let mut jwks = Vec::new();
        for block in same {
            let algorithm = block.cryptographic_algorithm.unwrap_or(A::Rsa.into());
            let block = block
                .cryptographic_algorithm(algorithm)
                .cryptographic_length(2048);
            let id = public(&mut client, block);
            let key = JwsKey::read(&mut client, &id, None).unwrap();
            jwks.push(key.jwk().to_string());
        }
        assert!(jwks.iter().all(|jwk| *jwk == jwks[0]), "{jwks:#?}");
    }
}

fn refused(client: &mut Client, id: &str, algorithm: Option<&str>, why: &str) {
    let error = JwsKey::read(client, id, algorithm).unwrap_err();
    assert!(matches!(error, Error::Key(_)), "{error:?}");
    assert!(error.to_string().contains(why), "{error}");
    assert_eq!(error.kind(), kmipkit::ErrorKind::Configuration);
    // The key was asked for.
    assert!(!error.nothing_was_sent());
}

#[test]
fn what_does_not_sign_tokens_is_refused() {
    let (mut client, _) = connected();
    let (private, p256) = pair(&mut client, ec(RecommendedCurve::P256));
    let secret = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap();
    // A private or a symmetric key is never published.
    refused(
        &mut client,
        &private,
        None,
        "is a Private Key, not a Public Key",
    );
    let secret = secret.unique_identifier.to_string();
    refused(
        &mut client,
        &secret,
        None,
        "is a Symmetric Key, not a Public Key",
    );
    // The algorithm is one of the key.
    for wrong in ["RS256", "ES384", "HS256", "none", ""] {
        let why = format!("the key is of P-256, which signs with ES256, not with `{wrong}`");
        refused(&mut client, &p256, Some(wrong), &why);
    }
    let (_, ed) = pair(&mut client, of(CryptographicAlgorithm::Ed25519));
    let named = JwsKey::read(&mut client, &ed, Some("Ed25519")).unwrap();
    assert_eq!(named.algorithm(), "Ed25519");
    assert!(named.jwk().contains(r#""alg":"Ed25519""#));
    refused(&mut client, &ed, Some("Ed448"), "with EdDSA, Ed25519, not");
    // Too short, and with no algorithm.
    let (_, short) = pair(&mut client, rsa(1024));
    refused(&mut client, &short, None, "an RSA key of 1024 bits");
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP256K1).unwrap();
    let k256 = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    let mut register = |format, bytes: Vec<u8>| {
        let block = KeyBlock::new(format, bytes)
            .cryptographic_algorithm(CryptographicAlgorithm::Ec)
            .cryptographic_length(256);
        public(&mut client, block)
    };
    let k256 = register(KeyFormatType::X509, k256.public_key_to_der().unwrap());
    let garbage = register(KeyFormatType::X509, vec![1, 2, 3]);
    let odd = register(KeyFormatType::Raw, vec![4; 65]);
    let why = match fips::refuses("the reason of a key of secp256k1, which cannot be read") {
        true => "no public key can be read in it",
        false => "JWS has no algorithm for this key",
    };
    refused(&mut client, &k256, None, why);
    refused(
        &mut client,
        &garbage,
        None,
        "no public key can be read in it",
    );
    refused(&mut client, &odd, None, "in the format Raw");
}

/// A signature that no receiver would take is never given.
#[test]
fn a_wrong_signature_is_an_error() {
    let (mut client, shared) = connected();
    let (private, public) = pair(&mut client, ec(RecommendedCurve::P256));
    let (other, _) = pair(&mut client, ec(RecommendedCurve::P256));
    let key = JwsKey::read(&mut client, &public, None).unwrap();
    let error = key.sign(&mut client, &other, b"a.b").unwrap_err();
    assert!(matches!(error, Error::UnexpectedResponse(_)), "{error:?}");
    assert!(error.to_string().contains("not one of ES256"), "{error}");
    // A server that hashes once more.
    shared.0.lock().unwrap().hashes_again = true;
    let error = key.sign(&mut client, &private, b"a.b").unwrap_err();
    assert!(matches!(error, Error::UnexpectedResponse(_)), "{error:?}");
}

#[test]
fn the_set_has_each_key_once() {
    let (mut client, _) = connected();
    let (_, first) = pair(&mut client, ec(RecommendedCurve::P256));
    let (_, second) = pair(&mut client, of(CryptographicAlgorithm::Ed25519));
    let first = JwsKey::read(&mut client, &first, None).unwrap();
    let second = JwsKey::read(&mut client, &second, None).unwrap();
    let set = jws::jwk_set([&first, &second, &first]);
    let both = format!(r#"{{"keys":[{},{}]}}"#, first.jwk(), second.jwk());
    assert_eq!(set, both);
    assert_eq!(jws::jwk_set([]), r#"{"keys":[]}"#);
    assert_eq!(JwkSet::from_bytes(&set).unwrap().keys().len(), 2);
}

/// The example, run as a reader runs it, prints what docs/jwt.md shows and
/// leaves nothing.
#[test]
fn the_example() {
    let certificates = certificates::Certificates::new();
    let server = servers::serve_signing_tokens(&certificates);
    let output = servers::run_example("jwt", &certificates, server.port);
    let page = include_str!("../../../docs/jwt.md").replace("\r\n", "\n");
    let (_, shown) = page.split_once("<!-- output: jwt -->\n```text\n").unwrap();
    assert_eq!(output, shown.split_once("```").unwrap().0);
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}

/// A server of KMIP 3.0 that names its objects by references, and takes
/// nothing else back.
#[test]
fn a_pair_named_by_references_signs() {
    let (mut client, shared) = connected();
    shared.0.lock().unwrap().refers = true;
    let (private, public) = pair(&mut client, ec(RecommendedCurve::P256));
    let (private, public) = (
        Identifier::Reference(private),
        Identifier::Reference(public),
    );
    let key = JwsKey::read(&mut client, &public, None).unwrap();
    key.sign(&mut client, &private, b"a.b").unwrap();
    let error = key.sign(&mut client, Identifier::placeholder(), b"a.b");
    assert!(matches!(error, Err(Error::InvalidRequest(_))));

    let key = SigningKey::read(&mut client, &private, &public).unwrap();
    assert_eq!(*key.private_key(), private);
    key.sign(&mut client, Some(HashingAlgorithm::Sha256), None, b"a")
        .unwrap();
    let error = SigningKey::read(&mut client, Identifier::Index(0), &public);
    assert!(matches!(error, Err(Error::InvalidRequest(_))));
}
