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
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Public};
use openssl::rsa::{Padding, Rsa};
use openssl::sha::sha256;
use openssl::sign::{RsaPssSaltlen, Verifier};

use crate::protocol::attributes::CryptographicParameters;
use crate::protocol::objects::{KeyMaterial, ManagedObject};
use crate::spec::{
    CryptographicAlgorithm, DigitalSignatureAlgorithm, HashingAlgorithm, KeyFormatType,
    MaskGenerator, PaddingMethod, RecommendedCurve,
};
use crate::{Client, Error};

/// The shortest RSA key JWS allows (RFC 7518 §3.3 and §3.5).
const MIN_RSA_BITS: u32 = 2048;

fn crypto(error: &ErrorStack) -> Error {
    Error::Key(format!("OpenSSL failed: {error}"))
}

fn base64url(bytes: &[u8]) -> String {
    base64::encode_block(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

/// How the signatures of an algorithm are asked for, read and checked.
#[derive(Clone, Copy)]
enum Scheme {
    /// The size of each of its two numbers.
    Ecdsa(Hash, i32),
    Pkcs1(Hash),
    Pss(Hash),
    /// EdDSA and ML-DSA: the message itself is signed.
    Whole,
}

#[derive(Clone, Copy)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn digest(self) -> MessageDigest {
        match self {
            Hash::Sha256 => MessageDigest::sha256(),
            Hash::Sha384 => MessageDigest::sha384(),
            Hash::Sha512 => MessageDigest::sha512(),
        }
    }

    fn kmip(self) -> HashingAlgorithm {
        match self {
            Hash::Sha256 => HashingAlgorithm::Sha256,
            Hash::Sha384 => HashingAlgorithm::Sha384,
            Hash::Sha512 => HashingAlgorithm::Sha512,
        }
    }
}

/// A key whose public half is a string of bytes, which JOSE writes as it is.
struct Plain {
    kmip: CryptographicAlgorithm,
    /// Its name in JOSE: the curve of an Ed25519 key, the algorithm of an
    /// ML-DSA one.
    name: &'static str,
    /// What its SubjectPublicKeyInfo has before those bytes.
    prefix: &'static [u8],
    size: usize,
}

const PLAIN: [Plain; 5] = [
    Plain {
        kmip: CryptographicAlgorithm::Ed25519,
        name: "Ed25519",
        prefix: &[48, 42, 48, 5, 6, 3, 43, 101, 112, 3, 33, 0],
        size: 32,
    },
    Plain {
        kmip: CryptographicAlgorithm::Ed448,
        name: "Ed448",
        prefix: &[48, 67, 48, 5, 6, 3, 43, 101, 113, 3, 58, 0],
        size: 57,
    },
    Plain {
        kmip: CryptographicAlgorithm::MlDsa44,
        name: "ML-DSA-44",
        prefix: b"\x30\x82\x05\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x03\x82\x05\x21\x00",
        size: 1312,
    },
    Plain {
        kmip: CryptographicAlgorithm::MlDsa65,
        name: "ML-DSA-65",
        prefix: b"\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xa1\x00",
        size: 1952,
    },
    Plain {
        kmip: CryptographicAlgorithm::MlDsa87,
        name: "ML-DSA-87",
        prefix: b"\x30\x82\x0a\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x03\x82\x0a\x21\x00",
        size: 2592,
    },
];

/// The public key of a pair of the KMS that signs tokens: which algorithm
/// it signs with, its JSON Web Key, and what checks each signature.
///
/// It holds no secret, and nothing of the KMS but the public key: many
/// threads use one at once, each with its own client (a
/// [`Pool`](crate::client::Pool) gives them).
pub struct JwsKey {
    key: PKey<Public>,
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
        public_key: &str,
        algorithm: Option<&str>,
    ) -> Result<JwsKey, Error> {
        // With no Key Format Type: a server gives the format it has, and none
        // is given by every server when asked for it (docs/jwt.md).
        let got = client.get(public_key).send()?;
        let ManagedObject::PublicKey(block) = &got.object else {
            return Err(Error::Key(format!(
                "the object `{public_key}` is a {}, not a Public Key: only a public key may be \
                 published",
                got.object_type
            )));
        };
        let format = block.key_format_type;
        let read = match block.key_material() {
            Some(KeyMaterial::TransparentEcPublicKey {
                recommended_curve,
                q_string,
            }) => transparent_ec(recommended_curve.known(), q_string),
            Some(KeyMaterial::TransparentRsaPublicKey {
                modulus,
                public_exponent,
            }) => transparent_rsa(modulus, public_exponent),
            Some(KeyMaterial::Bytes(bytes)) => match format.known() {
                Some(KeyFormatType::X509 | KeyFormatType::Pkcs8) => {
                    return Self::of_info(bytes, algorithm);
                }
                Some(KeyFormatType::Pkcs1) => {
                    Rsa::public_key_from_der_pkcs1(bytes).and_then(PKey::from_rsa)
                }
                Some(KeyFormatType::Raw) => {
                    let kmip = block.cryptographic_algorithm.and_then(|kind| kind.known());
                    let plain = PLAIN
                        .iter()
                        .find(|plain| Some(plain.kmip) == kmip && plain.size == bytes.len());
                    if let Some(plain) = plain {
                        return Self::of_info(&[plain.prefix, bytes].concat(), algorithm);
                    }
                    return Err(unreadable(&format.to_string()));
                }
                _ => return Err(unreadable(&format.to_string())),
            },
            _ => return Err(unreadable(&format.to_string())),
        };
        let key = read.map_err(|_| unreadable(&format.to_string()))?;
        Self::of_key(key, algorithm)
    }

    /// The key of a SubjectPublicKeyInfo.
    fn of_info(der: &[u8], algorithm: Option<&str>) -> Result<JwsKey, Error> {
        let plain = PLAIN.iter().find(|plain| {
            der.starts_with(plain.prefix) && der.len() == plain.prefix.len() + plain.size
        });
        let key = PKey::public_key_from_der(der).map_err(|_| match plain {
            Some(plain) if plain.name.starts_with("ML-DSA") => Error::Key(format!(
                "{} cannot check a signature of {}: OpenSSL 3.5 or later is needed",
                openssl::version::version(),
                plain.name
            )),
            _ => unreadable("SubjectPublicKeyInfo"),
        })?;
        let Some(plain) = plain else {
            return Self::of_key(key, algorithm);
        };
        let bytes = base64url(&der[plain.prefix.len()..]);
        let name = plain.name;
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
    fn of_key(key: PKey<Public>, algorithm: Option<&str>) -> Result<JwsKey, Error> {
        if let Ok(ec) = key.ec_key() {
            let (name, signs, hash, size) = match ec.group().curve_name() {
                Some(Nid::X9_62_PRIME256V1) => ("P-256", "ES256", Hash::Sha256, 32),
                Some(Nid::SECP384R1) => ("P-384", "ES384", Hash::Sha384, 48),
                Some(Nid::SECP521R1) => ("P-521", "ES512", Hash::Sha512, 66),
                _ => return Err(no_algorithm()),
            };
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
        if key.id() != Id::RSA {
            return Err(no_algorithm());
        }
        if key.bits() < MIN_RSA_BITS {
            return Err(Error::Key(format!(
                "the key is an RSA key of {} bits, and a token needs one of {MIN_RSA_BITS} or more \
                 (RFC 7518, 3.3)",
                key.bits()
            )));
        }
        let rsa = key.rsa().map_err(|error| crypto(&error))?;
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
        key: PKey<Public>,
        kind: &str,
        choices: &[(&'static str, Scheme)],
        wanted: Option<&str>,
        members: &str,
    ) -> Result<JwsKey, Error> {
        let wanted = wanted.unwrap_or(choices[0].0);
        let Some((algorithm, scheme)) = choices.iter().find(|(name, _)| *name == wanted) else {
            let mut names: Vec<_> = choices.iter().map(|(name, _)| *name).collect();
            names.dedup();
            return Err(Error::Key(format!(
                "the key is of {kind}, which signs with {}, not with `{wanted}`",
                names.join(", ")
            )));
        };
        let kid = base64url(&sha256(format!("{{{members}}}").as_bytes()));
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
        private_key: &str,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut call = client.sign(private_key, signing_input);
        if let Some(parameters) = self.parameters() {
            call = call.parameters(parameters);
        }
        let signature = call.send()?.signature_data.ok_or_else(|| {
            Error::UnexpectedResponse("the KMS's Sign has no Signature Data".into())
        })?;
        let read = match self.scheme {
            // DER, which most servers answer with, or R and S as JWS has them.
            Scheme::Ecdsa(_, size) => [fixed(&signature, size), Some(signature)],
            _ => [Some(signature), None],
        };
        read.into_iter()
            .flatten()
            .find(|signature| self.is_valid(signing_input, signature).unwrap_or(false))
            .ok_or_else(|| {
                Error::UnexpectedResponse(format!(
                    "the signature the KMS made with the key `{private_key}` is not one of {} of \
                     the public key: either they are not of the same pair, or the server signs in \
                     another way",
                    self.algorithm
                ))
            })
    }

    /// What *Sign* is asked for; `None` for the keys that sign in one way.
    fn parameters(&self) -> Option<CryptographicParameters> {
        let asked = |algorithm: CryptographicAlgorithm, hash: Hash| CryptographicParameters {
            cryptographic_algorithm: Some(algorithm.into()),
            hashing_algorithm: Some(hash.kmip().into()),
            ..Default::default()
        };
        // INTEROP 2026-12-22, Cosmian KMS 5.30.0 and PQCToday KMIP 0.17.0
        // (docs/interop): the first takes PKCS#1 v1.5, and any hash of ECDSA
        // but SHA-256, only from the Digital Signature Algorithm, and the
        // second the hash only from the Hashing Algorithm. KMIP 2.1 §4.16 has
        // both, so both are sent and say the same. PSS has no Digital
        // Signature Algorithm here: Utimaco ESKM 8.54.9 refuses it.
        Some(match self.scheme {
            Scheme::Whole => return None,
            Scheme::Ecdsa(hash, _) => CryptographicParameters {
                digital_signature_algorithm: Some(
                    match hash {
                        Hash::Sha256 => DigitalSignatureAlgorithm::EcdsaWithSha256,
                        Hash::Sha384 => DigitalSignatureAlgorithm::EcdsaWithSha384,
                        Hash::Sha512 => DigitalSignatureAlgorithm::EcdsaWithSha512,
                    }
                    .into(),
                ),
                ..asked(CryptographicAlgorithm::Ecdsa, hash)
            },
            Scheme::Pkcs1(hash) => CryptographicParameters {
                padding_method: Some(PaddingMethod::Pkcs1V1_5.into()),
                digital_signature_algorithm: Some(
                    match hash {
                        Hash::Sha256 => DigitalSignatureAlgorithm::Sha256WithRsaEncryption,
                        Hash::Sha384 => DigitalSignatureAlgorithm::Sha384WithRsaEncryption,
                        Hash::Sha512 => DigitalSignatureAlgorithm::Sha512WithRsaEncryption,
                    }
                    .into(),
                ),
                ..asked(CryptographicAlgorithm::Rsa, hash)
            },
            // RFC 7518 §3.5 fixes the mask and the salt, and what KMIP takes
            // when they are not said is something else (SHA-1).
            Scheme::Pss(hash) => CryptographicParameters {
                padding_method: Some(PaddingMethod::Pss.into()),
                salt_length: Some(hash.digest().size() as i32),
                mask_generator: Some(MaskGenerator::Mgf1.into()),
                mask_generator_hashing_algorithm: Some(hash.kmip().into()),
                ..asked(CryptographicAlgorithm::Rsa, hash)
            },
        })
    }

    /// Whether `signature`, as JWS writes it, is of `input` and this key.
    fn is_valid(&self, input: &[u8], signature: &[u8]) -> Result<bool, ErrorStack> {
        match self.scheme {
            Scheme::Ecdsa(hash, size) => {
                if signature.len() != 2 * size as usize {
                    return Ok(false);
                }
                let (r, s) = signature.split_at(size as usize);
                EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?
                    .verify(
                        &openssl::hash::hash(hash.digest(), input)?,
                        &*self.key.ec_key()?,
                    )
            }
            Scheme::Pkcs1(hash) => {
                let mut verifier = Verifier::new(hash.digest(), &self.key)?;
                verifier.set_rsa_padding(Padding::PKCS1)?;
                verifier.verify_oneshot(signature, input)
            }
            Scheme::Pss(hash) => {
                let mut verifier = Verifier::new(hash.digest(), &self.key)?;
                verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
                verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
                verifier.set_rsa_mgf1_md(hash.digest())?;
                verifier.verify_oneshot(signature, input)
            }
            Scheme::Whole => {
                Verifier::new_without_digest(&self.key)?.verify_oneshot(signature, input)
            }
        }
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

/// R and S of an ECDSA signature in DER, each written with `size` bytes.
fn fixed(der: &[u8], size: i32) -> Option<Vec<u8>> {
    let signature = EcdsaSig::from_der(der).ok()?;
    let mut both = signature.r().to_vec_padded(size).ok()?;
    both.extend(signature.s().to_vec_padded(size).ok()?);
    Some(both)
}

fn transparent_ec(
    curve: Option<RecommendedCurve>,
    point: &[u8],
) -> Result<PKey<Public>, ErrorStack> {
    let group = EcGroup::from_curve_name(match curve {
        Some(RecommendedCurve::P256) => Nid::X9_62_PRIME256V1,
        Some(RecommendedCurve::P384) => Nid::SECP384R1,
        Some(RecommendedCurve::P521) => Nid::SECP521R1,
        _ => Nid::UNDEF,
    })?;
    let point = EcPoint::from_bytes(&group, point, &mut *BigNumContext::new()?)?;
    PKey::from_ec_key(EcKey::from_public_key(&group, &point)?)
}

fn transparent_rsa(modulus: &[u8], exponent: &[u8]) -> Result<PKey<Public>, ErrorStack> {
    let (modulus, exponent) = (BigNum::from_slice(modulus)?, BigNum::from_slice(exponent)?);
    PKey::from_rsa(Rsa::from_public_components(modulus, exponent)?)
}

fn unreadable(format: &str) -> Error {
    Error::Key(format!(
        "the public key came in the format {format}, and what it holds is not a key that signs \
         tokens"
    ))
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
            let read = JwsKey::of_info(&hex(public), None);
            if algorithm.starts_with("ML-DSA") && openssl::version::number() < 0x3050_0000 {
                assert!(read.unwrap_err().to_string().contains("3.5 or later"));
                continue;
            }
            let key = read.unwrap();
            assert_eq!((key.algorithm(), key.kid()), (algorithm, kid));
            checked += 1;
            if signature == "-" {
                continue;
            }
            let padded = signature.replace('-', "+").replace('_', "/");
            let padding = "=".repeat((4 - signature.len() % 4) % 4);
            let mut signature = base64::decode_block(&(padded + &padding)).unwrap();
            assert!(key.is_valid(input.as_bytes(), &signature).unwrap());
            assert!(!key.is_valid(&input.as_bytes()[1..], &signature).unwrap());
            signature[20] ^= 1;
            assert!(!key.is_valid(input.as_bytes(), &signature).unwrap_or(false));
        }
        assert!(checked >= 5);
    }

    /// A signature in DER is R and S of the size of the curve, whatever the
    /// size of its two numbers: a short one, and one with a zero before it.
    #[test]
    fn der_is_written_with_a_fixed_size() {
        let mut short = vec![0; 31];
        short.push(5);
        let high = vec![0xff; 32];
        let der = [&[0x30, 0x26, 2, 1, 5, 2, 0x21, 0][..], &high].concat();
        assert_eq!(
            fixed(&der, 32),
            Some([short.clone(), high.clone()].concat())
        );
        let der = [&[0x30, 0x26, 2, 0x21, 0][..], &high, &[2, 1, 5]].concat();
        assert_eq!(fixed(&der, 32), Some([high.clone(), short].concat()));
        // A number of more bytes than the curve, and what is not DER.
        let der = [&[0x30, 0x27, 2, 0x22, 1, 0][..], &high, &[2, 1, 5]].concat();
        assert_eq!(fixed(&der, 32), None);
        assert_eq!(fixed(&[7; 64], 32), None);
    }
}
