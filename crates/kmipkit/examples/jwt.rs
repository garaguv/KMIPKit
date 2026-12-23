//! JSON Web Tokens signed with a private key that never leaves the KMS, and
//! the JWK Set with which others verify them, through the change of the key.
//!
//! The library gives the signature and the public key; the token is written
//! here, and a JOSE library, josekit, does what a receiver does with it.
//! docs/jwt.md says how long to wait at each step of the change.
//!
//! ```text
//! cargo run --example jwt
//! ```

mod common;

use std::process::ExitCode;

use josekit::jwk::JwkSet;
use josekit::jws::ES256;
use josekit::jwt;
use kmipkit::client::WithAttributes;
use kmipkit::jws::{self, JwsKey};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicDomainParameters;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, RecommendedCurve};
use kmipkit::{Client, Error};

fn main() -> ExitCode {
    common::run(|client| {
        // What was made, to remove it at the end whatever happens.
        let mut made = Vec::new();
        let result = example(client, &mut made);
        for id in made.iter().rev() {
            common::retire(client, id);
        }
        result
    })
}

/// What signs the tokens of this program: a private key of the KMS, and its
/// public key, read once.
struct Signer {
    private: String,
    key: JwsKey,
}

impl Signer {
    /// A new P-256 pair. A real program has the identifiers of its keys in
    /// its settings.
    fn new(client: &mut Client, made: &mut Vec<Identifier>) -> Result<Signer, Error> {
        let pair = client
            .create_key_pair(CryptographicAlgorithm::Ec, 256)
            .cryptographic_domain_parameters(CryptographicDomainParameters::curve(
                RecommendedCurve::P256,
            ))
            .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY)
            .send()?;
        let private = pair.private_key_unique_identifier;
        let public = pair.public_key_unique_identifier.to_string();
        made.extend([private.clone(), public.as_str().into()]);
        client.activate(&private).send()?;
        Ok(Signer {
            private: private.to_string(),
            key: JwsKey::read(client, &public, None)?,
        })
    }

    /// The token of `claims`, a JSON object: one *Sign* of the KMS.
    fn token(&self, client: &mut Client, claims: &str) -> Result<String, Error> {
        let (alg, kid) = (self.key.algorithm(), self.key.kid());
        let header = format!(r#"{{"alg":"{alg}","typ":"JWT","kid":"{kid}"}}"#);
        let input = format!("{}.{}", base64url(header), base64url(claims));
        let signature = self.key.sign(client, &self.private, input.as_bytes())?;
        Ok(format!("{input}.{}", base64url(signature)))
    }
}

fn base64url(bytes: impl AsRef<[u8]>) -> String {
    openssl::base64::encode_block(bytes.as_ref())
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// A receiver of tokens: it has read `jwks` from the program that signs
/// them, and takes only ES256 and the keys that are there.
fn receive(jwks: &str, token: &str) -> String {
    let set = JwkSet::from_bytes(jwks).expect("a JWK Set");
    let subject = || {
        let header = jwt::decode_header(token).ok()?;
        let jwk = *set.get(header.claim("kid")?.as_str()?).first()?;
        let verifier = ES256.verifier_from_jwk(jwk).ok()?;
        let (claims, _) = jwt::decode_with_verifier(token, &verifier).ok()?;
        claims.subject().map(str::to_string)
    };
    subject().unwrap_or_else(|| "refused".into())
}

fn example(client: &mut Client, made: &mut Vec<Identifier>) -> Result<(), Error> {
    let current = Signer::new(client, made)?;
    // What the program answers at /.well-known/jwks.json.
    let jwks = jws::jwk_set([&current.key]);
    println!("signs with {}", current.key.algorithm());

    let token = current.token(client, r#"{"sub":"ana"}"#)?;
    println!("the receiver reads: {}", receive(&jwks, &token));
    let mut parts: Vec<&str> = token.split('.').collect();
    let forged = base64url(r#"{"sub":"eva"}"#);
    parts[1] = &forged;
    println!("an altered token: {}", receive(&jwks, &parts.join(".")));

    // Another key: first it is published, and it does not sign until every
    // receiver has read the set again.
    let next = Signer::new(client, made)?;
    let jwks = jws::jwk_set([&current.key, &next.key]);
    println!("both are published: {}", receive(&jwks, &token));
    // Then it signs, and the old key stays there until its last token expires.
    let new = next.token(client, r#"{"sub":"luis"}"#)?;
    println!("the new key signs: {}", receive(&jwks, &new));
    let jwks = jws::jwk_set([&next.key]);
    println!("without the old key, its token: {}", receive(&jwks, &token));
    Ok(())
}
