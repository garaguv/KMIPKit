//! Signing JSON Web Tokens with a private key of the KMS, and publishing its
//! public key so that others verify them.
//!
//! This is what a JWT library cannot do by itself when the key is in a KMS:
//! [`JwsKey::sign`] gives the signature of a token as JWS writes it, and
//! [`JwsKey::jwk`] the public key as a JSON Web Key. It is not a JWT library:
//! the claims, the header and the verification are of the program or of the
//! library it uses.
//!
//! ```no_run
//! # fn example(client: &mut kmipkit::Client, input: &str) -> Result<(), kmipkit::Error> {
//! use kmipkit::jws::{self, JwsKey};
//!
//! // When the program starts: one Get of the public key.
//! let key = JwsKey::read(client, "the-public-key-id", None)?;
//! // The header of its tokens.
//! let header = format!(r#"{{"alg":"{}","kid":"{}"}}"#, key.algorithm(), key.kid());
//! // For each token: one Sign. `input` is base64url(header) + "." + base64url(claims).
//! let signature = key.sign(client, "the-private-key-id", input.as_bytes())?;
//! // What /.well-known/jwks.json answers: this key, and those it replaces.
//! let published = jws::jwk_set([&key]);
//! # let _ = (header, signature, published);
//! # Ok(()) }
//! ```
//!
//! [`docs/jwt.md`] has whole programs, the change of a key, how long a JWKS
//! may be cached and what each token costs. It is synchronous only.
//!
//! [`docs/jwt.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/jwt.md

use openssl::base64;
use openssl::bn::{BigNum, BigNumContext};
use openssl::error::ErrorStack;
use openssl::hash::{MessageDigest, hash};
use openssl::nid::Nid;
use openssl::pkey::Id;

use crate::protocol::Identifier;
use crate::signing::{Hash, Input, PublicKey, Scheme, crypto};
use crate::{Client, Error};

pub(crate) fn base64url(bytes: &[u8]) -> String {
    base64::encode_block(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// The public key of a pair of the KMS that signs tokens: which algorithm
/// it signs with, its JSON Web Key, and what checks each signature.
///
/// It holds no secret, and nothing of the KMS but the public key: many
/// threads use one at once, each with its own client (a
/// [`Pool`](crate::client::Pool) gives them).
pub struct JwsKey {
    key: PublicKey,
    scheme: Scheme,
    algorithm: &'static str,
    kid: String,
    jwk: String,
}

impl JwsKey {
    /// Reads the public key `public_key` (its *Unique Identifier*) with one
    /// *Get*.
    ///
    /// The key says the algorithm: ES256, ES384 or ES512 for P-256, P-384 or
    /// P-521; EdDSA for Ed25519 and Ed448; ML-DSA-44, ML-DSA-65 or ML-DSA-87;
    /// and RS256 for RSA. `algorithm` is for the two kinds of key that have
    /// more than one: RS256, RS384, RS512, PS256, PS384 or PS512 for RSA, and
    /// for an Ed25519 or Ed448 key that name, which RFC 9864 prefers to
    /// EdDSA. It is the program's choice, never what a token says.
    ///
    /// Fails with [`Error::Key`] if the object is not a public key (a private
    /// or a symmetric key never gets here), if JOSE has no algorithm for it,
    /// if it is not one of `algorithm`, or if it is an RSA key of less than
    /// 2048 bits.
    pub fn read(
        client: &mut Client,
        public_key: impl Into<Identifier>,
        algorithm: Option<&str>,
    ) -> Result<JwsKey, Error> {
        client
            .whole_call(|client| Self::of(PublicKey::read(client, &public_key.into())?, algorithm))
    }

    fn of(key: PublicKey, algorithm: Option<&str>) -> Result<JwsKey, Error> {
        let Some(plain) = key.plain else {
            return Self::of_numbers(key, algorithm);
        };
        let bytes = base64url(&key.der[plain.prefix.len()..]);
        let name = plain.name;
        // ML-KEM does not sign, and JOSE has no algorithm for SLH-DSA.
        if !name.starts_with("ML-DSA") && !name.starts_with("Ed") {
            return Err(no_algorithm());
        }
        let (default, members) = if name.starts_with("ML-DSA") {
            (
                name,
                format!(r#""alg":"{name}","kty":"AKP","pub":"{bytes}""#),
            )
        } else {
            (
                "EdDSA",
                format!(r#""crv":"{name}","kty":"OKP","x":"{bytes}""#),
            )
        };
        let choices = [(default, Scheme::Whole), (name, Scheme::Whole)];
        Self::new(key, name, &choices, algorithm, &members)
    }

    /// An EC or RSA key.
    fn of_numbers(key: PublicKey, algorithm: Option<&str>) -> Result<JwsKey, Error> {
        if let Some((curve, size)) = key.curve() {
            let (name, signs, hash) = match curve {
                Nid::X9_62_PRIME256V1 => ("P-256", "ES256", Hash::Sha256),
                Nid::SECP384R1 => ("P-384", "ES384", Hash::Sha384),
                _ => ("P-521", "ES512", Hash::Sha512),
            };
            let ec = key.key.ec_key().map_err(|error| crypto(&error))?;
            let point = || -> Result<(Vec<u8>, Vec<u8>), ErrorStack> {
                let (mut x, mut y) = (BigNum::new()?, BigNum::new()?);
                let mut context = BigNumContext::new()?;
                ec.public_key()
                    .affine_coordinates(ec.group(), &mut x, &mut y, &mut context)?;
                Ok((x.to_vec_padded(size)?, y.to_vec_padded(size)?))
            };
            let (x, y) = point().map_err(|error| crypto(&error))?;
            let members = format!(
                r#""crv":"{name}","kty":"EC","x":"{}","y":"{}""#,
                base64url(&x),
                base64url(&y)
            );
            let choices = [(signs, Scheme::Ecdsa(hash, size))];
            return Self::new(key, name, &choices, algorithm, &members);
        }
        if key.key.id() != Id::RSA {
            return Err(no_algorithm());
        }
        key.long_enough()?;
        let rsa = key.key.rsa().map_err(|error| crypto(&error))?;
        let members = format!(
            r#""e":"{}","kty":"RSA","n":"{}""#,
            base64url(&rsa.e().to_vec()),
            base64url(&rsa.n().to_vec())
        );
        let choices = [
            ("RS256", Scheme::Pkcs1(Hash::Sha256)),
            ("RS384", Scheme::Pkcs1(Hash::Sha384)),
            ("RS512", Scheme::Pkcs1(Hash::Sha512)),
            ("PS256", Scheme::Pss(Hash::Sha256)),
            ("PS384", Scheme::Pss(Hash::Sha384)),
            ("PS512", Scheme::Pss(Hash::Sha512)),
        ];
        Self::new(key, "RSA", &choices, algorithm, &members)
    }

    /// `members` are those of the RFC 7638 thumbprint, in its order.
    fn new(
        key: PublicKey,
        kind: &str,
        choices: &[(&'static str, Scheme)],
        wanted: Option<&str>,
        members: &str,
    ) -> Result<JwsKey, Error> {
        let wanted = wanted.unwrap_or(choices[0].0);
        let Some((algorithm, scheme)) = choices.iter().find(|(name, _)| *name == wanted) else {
            let mut names: Vec<_> = choices.iter().map(|(name, _)| *name).collect();
            names.dedup();
            return Err(Error::Key(
                format!(
                    "the key is of {kind}, which signs with {}, not with `{wanted}`",
                    names.join(", ")
                )
                .into(),
            ));
        };
        let digest = hash(MessageDigest::sha256(), format!("{{{members}}}").as_bytes())
            .map_err(|error| crypto(&error))?;
        let kid = base64url(&digest);
        let mut jwk = format!("{{{members}");
        if !members.contains(r#""alg":"#) {
            jwk += &format!(r#","alg":"{algorithm}""#);
        }
        jwk += &format!(r#","use":"sig","kid":"{kid}"}}"#);
        Ok(JwsKey {
            key,
            scheme: *scheme,
            algorithm,
            kid,
            jwk,
        })
    }

    /// The `alg` of the header of its tokens: `ES256`.
    pub fn algorithm(&self) -> &str {
        self.algorithm
    }

    /// The `kid` of the header of its tokens and of its JWK: the thumbprint
    /// of the public key (RFC 7638, SHA-256), the same wherever it is
    /// computed. It does not say how the KMS names the key.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The public key as a JSON Web Key, with `kid`, `alg` and
    /// `"use":"sig"`.
    pub fn jwk(&self) -> &str {
        &self.jwk
    }

    /// Signs with one *Sign* of the private key `private_key` (its *Unique
    /// Identifier*), and gives the signature as JWS writes it, before
    /// base64url: for ECDSA, R and S, each of the size of the curve, whatever
    /// the server answers with.
    ///
    /// `signing_input` is the *JWS Signing Input*: the header and the claims,
    /// each in base64url, with a `.` between them. It is sent whole, and the
    /// server hashes it.
    ///
    /// The signature is checked here with the public key before it is given.
    /// One that is not right fails with [`Error::UnexpectedResponse`]: the
    /// private key is of another pair, or the server signs in another way.
    pub fn sign(
        &self,
        client: &mut Client,
        private_key: impl Into<Identifier>,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, Error> {
        client.whole_call(|client| {
            let input = Input::Message(signing_input);
            self.key.sign(
                client,
                &private_key.into(),
                self.scheme,
                input,
                self.algorithm,
            )
        })
    }
}

impl std::fmt::Debug for JwsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwsKey")
            .field("algorithm", &self.algorithm)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// The JWK Set of `keys` (RFC 7517 §5), `{"keys":[...]}`: what a program
/// answers at the address its verifiers read. The same key twice is there
/// once. It has public keys only: there is no way to make a [`JwsKey`] of
/// another.
pub fn jwk_set<'a>(keys: impl IntoIterator<Item = &'a JwsKey>) -> String {
    let mut jwks: Vec<&str> = Vec::new();
    for key in keys {
        if !jwks.contains(&key.jwk()) {
            jwks.push(key.jwk());
        }
    }
    format!(r#"{{"keys":[{}]}}"#, jwks.join(","))
}

fn no_algorithm() -> Error {
    Error::Key(
        "JWS has no algorithm for this key: it is not RSA, P-256, P-384, P-521, Ed25519, Ed448 \
         or ML-DSA"
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let digits = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
        (0..text.len()).step_by(2).map(digits).collect()
    }

    /// The keys and signatures of RFC 7515, 7638, 8037 and 9964.
    #[test]
    fn the_examples_of_the_rfcs() {
        let mut checked = 0;
        for line in include_str!("../../../docs/jwt/vectors.txt").lines() {
            let words: Vec<&str> = line.split(' ').collect();
            let [_, algorithm, kid, _, public, input, signature] = words[..] else {
                assert!(line.starts_with('#'), "{line}");
                continue;
            };
            let read = PublicKey::of_info(&hex(public)).and_then(|key| JwsKey::of(key, None));
            if algorithm.starts_with("ML-DSA") && openssl::version::number() < 0x3050_0000 {
                assert!(read.unwrap_err().to_string().contains("3.5 or later"));
                continue;
            }
            let key = read.unwrap();
            assert_eq!((key.algorithm(), key.kid()), (algorithm, kid));
            let valid = |input: &str, signature: &[u8]| {
                key.key
                    .is_valid(key.scheme, Input::Message(input.as_bytes()), signature)
            };
            checked += 1;
            if signature == "-" {
                continue;
            }
            let padded = signature.replace('-', "+").replace('_', "/");
            let padding = "=".repeat((4 - signature.len() % 4) % 4);
            let mut signature = base64::decode_block(&(padded + &padding)).unwrap();
            assert!(valid(input, &signature).unwrap());
            assert!(!valid(&input[1..], &signature).unwrap());
            signature[20] ^= 1;
            assert!(!valid(input, &signature).unwrap_or(false));
        }
        assert!(checked >= 5);
    }
}
