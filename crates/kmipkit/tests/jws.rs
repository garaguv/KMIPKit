//! Signing tokens (`kmipkit::jws`, docs/jwt.md) with keys of the fake server
//! whose signatures are real. The tokens are verified by josekit, from the
//! JWK Set alone.

mod certificates;
mod fake;
mod servers;

use fake::Shared;
use josekit::jwk::{Jwk, JwkSet};
use josekit::jws::{self as jose, JwsVerifier};
use kmipkit::jws::{self, JwsKey};
use kmipkit::protocol::attributes::{Attribute, CryptographicDomainParameters};
use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, ManagedObject};
use kmipkit::protocol::operations::CreateKeyPairRequest;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, KeyFormatType, RecommendedCurve,
};
use kmipkit::{Client, Error, Version};
use openssl::pkey::PKey;
use openssl::rsa::Rsa;

fn connected() -> (Client, Shared) {
    let shared = Shared::new(&[Version::V3_0]);
    shared.0.lock().unwrap().signs_tokens = true;
    (Client::over(shared.clone(), Version::V3_0), shared)
}

/// An Active pair: its private and its public key.
fn pair(client: &mut Client, attributes: Vec<Attribute>) -> (String, String) {
    let pair = client
        .send(&CreateKeyPairRequest {
            common_attributes: Some(attributes),
            private_key_attributes: Some(vec![Attribute::CryptographicUsageMask(
                CryptographicUsageMask::SIGN,
            )]),
            public_key_attributes: Some(vec![Attribute::CryptographicUsageMask(
                CryptographicUsageMask::VERIFY,
            )]),
            ..Default::default()
        })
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

fn verifier(jwk: &Jwk) -> Box<dyn JwsVerifier> {
    match jwk.algorithm().unwrap() {
        "ES256" => Box::new(jose::ES256.verifier_from_jwk(jwk).unwrap()),
        "ES384" => Box::new(jose::ES384.verifier_from_jwk(jwk).unwrap()),
        "ES512" => Box::new(jose::ES512.verifier_from_jwk(jwk).unwrap()),
        "RS256" => Box::new(jose::RS256.verifier_from_jwk(jwk).unwrap()),
        "RS384" => Box::new(jose::RS384.verifier_from_jwk(jwk).unwrap()),
        "RS512" => Box::new(jose::RS512.verifier_from_jwk(jwk).unwrap()),
        "PS256" => Box::new(jose::PS256.verifier_from_jwk(jwk).unwrap()),
        "PS384" => Box::new(jose::PS384.verifier_from_jwk(jwk).unwrap()),
        "PS512" => Box::new(jose::PS512.verifier_from_jwk(jwk).unwrap()),
        "EdDSA" => Box::new(jose::EdDSA.verifier_from_jwk(jwk).unwrap()),
        other => panic!("{other}"),
    }
}

/// What a receiver does with a token: the key of its `kid` in the set.
fn accepted(jwks: &str, token: &str) -> bool {
    let header = josekit::jwt::decode_header(token).unwrap();
    let kid = header.claim("kid").unwrap().as_str().unwrap();
    let set = JwkSet::from_bytes(jwks).unwrap();
    let Some(jwk) = set.get(kid).first().copied() else {
        return false;
    };
    assert_eq!(jwk.key_use(), Some("sig"));
    let verified = josekit::jwt::decode_with_verifier(token, &*verifier(jwk));
    verified.is_ok_and(|(claims, _)| claims.subject() == Some("ana"))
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
    assert_eq!(key.jwk().matches("alg").count(), 1);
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
fn the_examples_of_the_rfcs() {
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

/// The JWK is the same in every format a server may answer with.
#[test]
fn every_format_of_a_public_key() {
    use CryptographicAlgorithm as A;
    let (mut client, _) = connected();
    let transparent = |format: KeyFormatType, material: KeyMaterial| KeyBlock {
        key_value: Some(KeyValue::Plain {
            key_material: material,
            attributes: Vec::new(),
        }),
        ..KeyBlock::new(format, vec![])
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
}

#[test]
fn what_does_not_sign_tokens_is_refused() {
    let (mut client, _) = connected();
    let (private, p256) = pair(&mut client, ec(RecommendedCurve::P256));
    let secret = client.create_aes_key(256).send().unwrap();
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
    refused(
        &mut client,
        &k256,
        None,
        "JWS has no algorithm for this key",
    );
    refused(&mut client, &garbage, None, "not a key that signs tokens");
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
    let folder = std::env::temp_dir().join(format!("kmipkit-jwt-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let write = |name: &str, contents: Vec<u8>| {
        std::fs::write(folder.join(name), contents).unwrap();
        folder.join(name)
    };
    let output = std::process::Command::new(env!("CARGO"))
        .args(["run", "-q", "-p", "kmipkit", "--example", "jwt"])
        .env("KMIP_HOST", "localhost")
        .env("KMIP_PORT", server.port.to_string())
        .env(
            "KMIP_CA",
            write("ca.pem", certificates.authority.certificate_pem()),
        )
        .env(
            "KMIP_CERT",
            write("client.pem", certificates.client.certificate_pem()),
        )
        .env(
            "KMIP_KEY",
            write("client.key", certificates.client.key_pem()),
        )
        .env_remove("KMIP_PROFILE")
        .env_remove("KMIP_CONNECTION")
        .output()
        .unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace("\r\n", "\n");
    assert!(output.status.success(), "{}", text(&output.stderr));
    let page = text(include_bytes!("../../../docs/jwt.md"));
    let (_, shown) = page.split_once("<!-- output: jwt -->\n```text\n").unwrap();
    assert_eq!(text(&output.stdout), shown.split_once("```").unwrap().0);
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}
