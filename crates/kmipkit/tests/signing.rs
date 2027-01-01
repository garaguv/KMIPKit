//! A key of the KMS for the libraries that sign with a key they are given
//! (`kmipkit::signing`, docs/platform-keys.md): keys of the fake server whose
//! signatures are real, checked by OpenSSL, and a TLS server of rustls with
//! one of them (`examples/tls_key.rs`).

mod certificates;
mod fake;
mod receiver;
mod servers;

use fake::Shared;
use kmipkit::protocol::attributes::{Attribute, CryptographicDomainParameters};
use kmipkit::protocol::operations::CreateKeyPairRequest;
use kmipkit::signing::SigningKey;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, HashingAlgorithm, PaddingMethod,
    RecommendedCurve,
};
use kmipkit::{Client, Error, ErrorKind, Version};
use openssl::hash::MessageDigest;

use CryptographicAlgorithm as A;
use HashingAlgorithm::{Sha1, Sha256, Sha384, Sha512};
use PaddingMethod::{Pkcs1V1_5, Pss};

fn connected() -> (Client, Shared) {
    let shared = Shared::new(&[Version::V2_1]);
    shared.0.lock().unwrap().signs_tokens = true;
    (Client::over(shared.clone(), Version::V2_1), shared)
}

/// An Active pair: its private and its public key.
fn pair(client: &mut Client, attributes: Vec<Attribute>) -> (String, String) {
    let pair = client
        .send(&CreateKeyPairRequest::default().with(|made| {
            made.common_attributes = Some(attributes);
            made.private_key_attributes = Some(vec![Attribute::CryptographicUsageMask(
                CryptographicUsageMask::SIGN | CryptographicUsageMask::DECRYPT,
            )]);
            made.public_key_attributes = Some(vec![Attribute::CryptographicUsageMask(
                CryptographicUsageMask::VERIFY,
            )]);
        }))
        .unwrap();
    let private = pair.private_key_unique_identifier.to_string();
    client.activate(private.as_str()).send().unwrap();
    (private, pair.public_key_unique_identifier.to_string())
}

fn key(
    client: &mut Client,
    algorithm: A,
    bits: i32,
    curve: Option<RecommendedCurve>,
) -> SigningKey {
    let mut attributes = vec![Attribute::CryptographicAlgorithm(algorithm.into())];
    match curve {
        Some(curve) => attributes.push(Attribute::CryptographicDomainParameters(
            CryptographicDomainParameters::curve(curve),
        )),
        None => attributes.push(Attribute::CryptographicLength(bits)),
    }
    let (private, public) = pair(client, attributes);
    let key = SigningKey::read(client, &private, &public).unwrap();
    assert_eq!(key.private_key().to_string(), private);
    key
}

fn digest(hash: HashingAlgorithm) -> MessageDigest {
    match hash {
        Sha256 => MessageDigest::sha256(),
        Sha384 => MessageDigest::sha384(),
        _ => MessageDigest::sha512(),
    }
}

/// What a receiver does, with the public key alone.
fn verifies(
    key: &SigningKey,
    hash: Option<HashingAlgorithm>,
    padding: Option<PaddingMethod>,
    message: &[u8],
    signature: &[u8],
) -> bool {
    let hash = hash.map_or("none", |hash| hash.name());
    let padding = if padding == Some(Pss) { "pss" } else { "other" };
    receiver::verifies(hash, padding, key.public_key_der(), message, signature)
}

#[test]
fn every_scheme_signs_a_message_and_its_digest() {
    let (mut client, shared) = connected();
    let curves = [
        RecommendedCurve::P256,
        RecommendedCurve::P384,
        RecommendedCurve::P521,
    ];
    let mut cases = Vec::new();
    for curve in curves {
        cases.push((key(&mut client, A::Ec, 0, Some(curve)), vec![None]));
    }
    cases.push((
        key(&mut client, A::Rsa, 2048, None),
        vec![Some(Pkcs1V1_5), Some(Pss)],
    ));
    for two_numbers in [false, true] {
        shared.0.lock().unwrap().ecdsa_as_two_numbers = two_numbers;
        for (key, paddings) in &cases {
            for padding in paddings {
                // Any hash with any curve: a digest longer than it is cut.
                for hash in [Sha256, Sha384, Sha512] {
                    let made = key
                        .sign(&mut client, Some(hash), *padding, b"message")
                        .unwrap();
                    assert!(verifies(key, Some(hash), *padding, b"message", &made));
                    let hashed = openssl::hash::hash(digest(hash), b"message").unwrap();
                    let made = key
                        .sign_digest(&mut client, hash, *padding, &hashed)
                        .unwrap();
                    assert!(verifies(key, Some(hash), *padding, b"message", &made));
                }
            }
        }
    }
    // Two rounds, each with three curves and two paddings, and three hashes.
    assert_eq!(shared.0.lock().unwrap().digests_signed, 2 * 5 * 3);
    let ed = key(&mut client, A::Ed25519, 256, None);
    let made = ed.sign(&mut client, None, None, b"message").unwrap();
    assert!(verifies(&ed, None, None, b"message", &made));
}

/// A message too large for a request goes as its digest; of Ed25519 there is
/// none, and it goes whole.
#[test]
fn a_long_message_is_hashed_here() {
    let (mut client, shared) = connected();
    let digests = || shared.0.lock().unwrap().digests_signed;
    let p256 = key(&mut client, A::Ec, 0, Some(RecommendedCurve::P256));
    let mut message = vec![7; 1 << 20];
    let made = p256
        .sign(&mut client, Some(Sha256), None, &message)
        .unwrap();
    assert!(verifies(&p256, Some(Sha256), None, &message, &made));
    assert_eq!(digests(), 0);
    message.push(7);
    let made = p256
        .sign(&mut client, Some(Sha256), None, &message)
        .unwrap();
    assert!(verifies(&p256, Some(Sha256), None, &message, &made));
    assert_eq!(digests(), 1);
    let ed = key(&mut client, A::Ed25519, 256, None);
    let made = ed.sign(&mut client, None, None, &message).unwrap();
    assert!(verifies(&ed, None, None, &message, &made));
    assert_eq!(digests(), 1);
}

#[test]
fn what_a_key_does_not_do_is_refused_before_it_is_sent() {
    let (mut client, shared) = connected();
    let p256 = key(&mut client, A::Ec, 0, Some(RecommendedCurve::P256));
    let rsa = key(&mut client, A::Rsa, 2048, None);
    let ed = key(&mut client, A::Ed25519, 256, None);
    let sent = shared.0.lock().unwrap().received.len();
    let wrong = [
        (&p256, Some(Sha256), Some(Pss), "an EC key takes"),
        (&p256, None, None, "an EC key takes"),
        (&p256, Some(HashingAlgorithm::Sha1), None, "the hash Sha1"),
        (&rsa, Some(Sha256), None, "an RSA key takes"),
        (
            &rsa,
            Some(HashingAlgorithm::Sha1),
            Some(Pkcs1V1_5),
            "an RSA key takes",
        ),
        (
            &rsa,
            Some(Sha256),
            Some(PaddingMethod::Oaep),
            "the padding Oaep",
        ),
        (&rsa, None, Some(Pkcs1V1_5), "the hash none"),
        (&ed, Some(Sha512), None, "an Ed25519 key takes neither"),
        (&ed, None, Some(Pss), "an Ed25519 key takes neither"),
    ];
    for (key, hash, padding, why) in wrong {
        let error = key
            .sign(&mut client, hash, padding, b"message")
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration);
        assert!(matches!(error, Error::Key(_)), "{error:?}");
        assert!(error.nothing_was_sent());
        assert!(error.to_string().contains(why), "{error}");
    }
    let error = p256
        .sign_digest(&mut client, Sha384, None, &[0; 32])
        .unwrap_err();
    assert!(
        error.to_string().contains("32 bytes are not a digest"),
        "{error}"
    );
    let error = ed
        .sign_digest(&mut client, Sha512, None, &[0; 64])
        .unwrap_err();
    assert!(
        error.to_string().contains("messages, not digests"),
        "{error}"
    );
    assert_eq!(shared.0.lock().unwrap().received.len(), sent);
}

#[test]
fn a_key_that_does_not_sign_is_refused_when_it_is_read() {
    let (mut client, _) = connected();
    let refused = |client: &mut Client, public: &str, why: &str| {
        let error = SigningKey::read(client, "private", public).unwrap_err();
        assert!(matches!(error, Error::Key(_)), "{error:?}");
        assert!(!error.nothing_was_sent());
        assert!(error.to_string().contains(why), "{error}");
    };
    let of = |algorithm: A, bits| {
        vec![
            Attribute::CryptographicAlgorithm(algorithm.into()),
            Attribute::CryptographicLength(bits),
        ]
    };
    let (private, short) = pair(&mut client, of(A::Rsa, 1024));
    refused(&mut client, &private, "is a Private Key, not a Public Key");
    refused(&mut client, &short, "an RSA key of 1024 bits");
    let (_, ed448) = pair(&mut client, of(A::Ed448, 448));
    refused(&mut client, &ed448, "it is not RSA, P-256");
}

/// What OpenSSL encrypts with the public key, with the same hash in the mask
/// and with another.
#[test]
fn an_rsa_key_decrypts_with_oaep() {
    let (mut client, shared) = connected();
    let rsa = key(&mut client, A::Rsa, 2048, None);
    let public = openssl::pkey::PKey::public_key_from_der(rsa.public_key_der()).unwrap();
    let encrypted = |hash: MessageDigest, mask: MessageDigest| {
        let mut encrypter = openssl::encrypt::Encrypter::new(&public).unwrap();
        encrypter
            .set_rsa_padding(openssl::rsa::Padding::PKCS1_OAEP)
            .unwrap();
        encrypter.set_rsa_oaep_md(hash).unwrap();
        encrypter.set_rsa_mgf1_md(mask).unwrap();
        let mut out = vec![0; encrypter.encrypt_len(b"a data key").unwrap()];
        let size = encrypter.encrypt(b"a data key", &mut out).unwrap();
        out.truncate(size);
        out
    };
    for (hash, of_openssl) in [
        (Sha1, MessageDigest::sha1()),
        (Sha256, MessageDigest::sha256()),
        (Sha384, MessageDigest::sha384()),
        (Sha512, MessageDigest::sha512()),
    ] {
        let same = encrypted(of_openssl, of_openssl);
        let plain = rsa.decrypt(&mut client, hash, None, &same).unwrap();
        assert_eq!(*plain, b"a data key");
        let other = encrypted(of_openssl, MessageDigest::sha1());
        let plain = rsa.decrypt(&mut client, hash, Some(Sha1), &other).unwrap();
        assert_eq!(*plain, b"a data key");
    }
    // The server says that the padding is not right.
    let error = rsa
        .decrypt(&mut client, Sha256, None, &[0; 256])
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Server, "{error}");

    let p256 = key(&mut client, A::Ec, 0, Some(RecommendedCurve::P256));
    let sent = shared.0.lock().unwrap().received.len();
    let sha3 = HashingAlgorithm::Sha3_256;
    for (key, hash, mask, why) in [
        (&p256, Sha256, None, "only an RSA key"),
        (&rsa, sha3, None, "not Sha3_256"),
        (&rsa, Sha256, Some(sha3), "not Sha3_256"),
    ] {
        let error = key.decrypt(&mut client, hash, mask, &[0; 256]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Configuration);
        assert!(error.to_string().contains(why), "{error}");
    }
    assert_eq!(shared.0.lock().unwrap().received.len(), sent);
}

/// A signature of RSA is as long as the key (RFC 8017 §8), also from a server
/// that writes it as a number, without its leading zeros: one in 256.
#[test]
fn a_short_signature_of_rsa_has_its_zeros() {
    let (mut client, shared) = connected();
    shared.0.lock().unwrap().strips_zeros = true;
    let rsa = key(&mut client, A::Rsa, 2048, None);
    for padding in [Pkcs1V1_5, Pss] {
        shared.0.lock().unwrap().stripped = 0;
        for number in 0_u32.. {
            let message = number.to_be_bytes();
            let signature = rsa.sign(&mut client, Some(Sha256), Some(padding), &message);
            assert_eq!(signature.unwrap().len(), 256);
            if shared.0.lock().unwrap().stripped > 0 {
                break;
            }
        }
    }
}

/// Neither the key of another pair nor a server that hashes twice gives a
/// signature: an error, here.
#[test]
fn a_wrong_signature_is_not_given() {
    let (mut client, shared) = connected();
    let wrong = |error: Error, why: &str| {
        assert_eq!(error.kind(), ErrorKind::InvalidResponse);
        assert!(error.to_string().contains(why), "{error}");
    };
    let ec = |curve| {
        vec![
            Attribute::CryptographicDomainParameters(CryptographicDomainParameters::curve(curve)),
            Attribute::CryptographicAlgorithm(A::Ec.into()),
        ]
    };
    let (one, _) = pair(&mut client, ec(RecommendedCurve::P256));
    let (_, other) = pair(&mut client, ec(RecommendedCurve::P256));
    let mixed = SigningKey::read(&mut client, &one, &other).unwrap();
    let error = mixed
        .sign(&mut client, Some(Sha256), None, b"message")
        .unwrap_err();
    wrong(error, "not of the same pair");

    let p256 = key(&mut client, A::Ec, 0, Some(RecommendedCurve::P256));
    shared.0.lock().unwrap().hashes_digests_again = true;
    // Utimaco ESKM 8.54.9 (E5): a message is signed well, and a digest is not.
    p256.sign(&mut client, Some(Sha256), None, b"message")
        .unwrap();
    let error = p256
        .sign_digest(&mut client, Sha256, None, &[7; 32])
        .unwrap_err();
    wrong(error, "some hash the Digested Data again");
}

/// `examples/tls_key.rs`: a handshake of TLS 1.3 between rustls and OpenSSL,
/// signed by the server of the test.
#[test]
fn the_example_serves_tls() {
    let certificates = certificates::Certificates::new();
    let server = servers::serve_signing_tokens(&certificates);
    let output = servers::run_example("tls_key", &certificates, server.port);
    assert_eq!(
        output,
        "TLSv1.3, and the server says: hello, signed by the KMS\n"
    );
    assert_eq!(server.state.lock().unwrap().stored(), 0);
}
