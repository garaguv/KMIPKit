//! Who receives the tokens signed with a key of the KMS: josekit, a library
//! that knows nothing of KMIPKit, with the JWK Set alone.

#![allow(dead_code)] // each test binary uses a different part

use josekit::jwk::{Jwk, JwkSet};
use josekit::jws::{self as jose, JwsVerifier};

/// Whose is `token` (its `sub`), or nothing if it is not signed with a key of
/// `jwks`: the one of its `kid`, with the algorithm that key says.
pub fn subject(jwks: &str, token: &str) -> Option<String> {
    let header = josekit::jwt::decode_header(token).ok()?;
    let set = JwkSet::from_bytes(jwks).expect("a JWK Set");
    let jwk = *set.get(header.claim("kid")?.as_str()?).first()?;
    assert_eq!(jwk.key_use(), Some("sig"));
    let verified = josekit::jwt::decode_with_verifier(token, &*verifier(jwk));
    Some(verified.ok()?.0.subject()?.to_string())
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

/// Whether `signature` is of `message`, as OpenSSL says with the public key
/// alone (a DER SubjectPublicKeyInfo). `hash` is `SHA-256`, `SHA-384`,
/// `SHA-512` or `none`; `padding` is `pss`, whose salt is as long as the hash,
/// or anything else.
pub fn verifies(
    hash: &str,
    padding: &str,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    use openssl::hash::MessageDigest;
    use openssl::sign::{RsaPssSaltlen, Verifier};
    let public = openssl::pkey::PKey::public_key_from_der(public).unwrap();
    let mut verifier = match hash {
        "SHA-256" => Verifier::new(MessageDigest::sha256(), &public),
        "SHA-384" => Verifier::new(MessageDigest::sha384(), &public),
        "SHA-512" => Verifier::new(MessageDigest::sha512(), &public),
        "none" => Verifier::new_without_digest(&public),
        other => panic!("no test signs with {other}"),
    }
    .unwrap();
    if padding == "pss" {
        let pss = openssl::rsa::Padding::PKCS1_PSS;
        verifier.set_rsa_padding(pss).unwrap();
        let salt = RsaPssSaltlen::DIGEST_LENGTH;
        verifier.set_rsa_pss_saltlen(salt).unwrap();
    }
    verifier.verify_oneshot(signature, message).unwrap_or(false)
}
