//! A private key that stays in the KMS, for the libraries and the TLS stacks
//! that sign, or decrypt, with a key they are given.
//!
//! [`SigningKey`] asks the KMS for the signature, and has it as those
//! libraries want it: RSA PKCS#1 v1.5 and PSS, ECDSA in DER, and Ed25519. It
//! implements no trait of another crate: `examples/tls_key.rs` has the few
//! lines that make of it the key of a rustls server, to copy.
//!
//! ```no_run
//! # fn example(client: &mut kmipkit::Client, message: &[u8]) -> Result<(), kmipkit::Error> {
//! use kmipkit::signing::SigningKey;
//! use kmipkit::spec::{HashingAlgorithm, PaddingMethod};
//!
//! // When the program starts: one Get of the public key.
//! let key = SigningKey::read(client, "the-private-key-id", "the-public-key-id")?;
//! // For each signature: one Sign.
//! let signature = key.sign(client, Some(HashingAlgorithm::Sha256), Some(PaddingMethod::Pss), message)?;
//! # let _ = signature;
//! # Ok(()) }
//! ```
//!
//! [`docs/platform-keys.md`] says what each language has and what does not
//! work. It is synchronous only.
//!
//! [`docs/platform-keys.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/platform-keys.md

use openssl::asn1::Asn1Object;
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::md::Md;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Verifier};

use crate::protocol::Identifier;
use crate::protocol::attributes::CryptographicParameters;
use crate::protocol::objects::{KeyBlock, KeyMaterial, ManagedObject};
use crate::protocol::operations::{Data, DecryptRequest, SignRequest};
use crate::spec::{
    CryptographicAlgorithm, Enumeration as _, HashingAlgorithm, KeyFormatType, PaddingMethod,
    RecommendedCurve,
};
use crate::{Client, Error, Secret};

/// The shortest RSA key that signs here: what JWS (RFC 7518 §3.3 and §3.5) and
/// NIST SP 800-131A ask for.
const MIN_RSA_BITS: u32 = 2048;

/// The longest message that is sent whole. Of a longer one the digest is made
/// here and sent: servers limit the size of a request.
const WHOLE: usize = 1 << 20;

/// A private key of the KMS that signs, by its name, and its public key, which
/// checks each signature.
///
/// It holds no secret: many threads use one at once, each with its own client
/// (a [`Pool`](crate::client::Pool) gives them).
#[derive(Debug)]
pub struct SigningKey {
    private_key: Identifier,
    public: PublicKey,
}

impl SigningKey {
    /// The pair of `private_key` and `public_key` (their *Unique
    /// Identifiers*). The public key is read with one *Get*; nothing is asked
    /// of the private one, which the first signature shows to be of the pair.
    ///
    /// Fails with [`Error::Key`] if `public_key` is not a public key, or is not
    /// RSA of 2048 bits or more, P-256, P-384, P-521 or Ed25519.
    pub fn read(
        client: &mut Client,
        private_key: impl Into<Identifier>,
        public_key: impl Into<Identifier>,
    ) -> Result<SigningKey, Error> {
        client.whole_call(|client| {
            let private_key = private_key.into();
            (private_key.outside_a_batch()).map_err(Error::InvalidRequest)?;
            let public = PublicKey::read(client, &public_key.into())?;
            let known = match &public.plain {
                Some(plain) => plain.kmip == CryptographicAlgorithm::Ed25519,
                None => public.key.id() == Id::RSA || public.curve().is_some(),
            };
            if !known {
                return Err(Error::Key(
                "the key does not sign for other libraries: it is not RSA, P-256, P-384, P-521 or \
                 Ed25519"
                    .into(),
            ));
            }
            public.long_enough()?;
            Ok(SigningKey {
                private_key,
                public,
            })
        })
    }

    /// The *Unique Identifier* of the private key.
    pub fn private_key(&self) -> &Identifier {
        &self.private_key
    }

    /// The public key as a DER SubjectPublicKeyInfo, which every library
    /// reads.
    pub fn public_key_der(&self) -> &[u8] {
        &self.public.der
    }

    /// The hash and the padding that [`sign`](Self::sign) takes of any key like
    /// this one, whatever a server says that it is.
    pub(crate) fn usual(&self) -> (Option<HashingAlgorithm>, Option<PaddingMethod>) {
        match (&self.public.plain, self.public.curve()) {
            (Some(_), _) => (None, None),
            (None, Some(_)) => (Some(HashingAlgorithm::Sha256), None),
            (None, None) => (
                Some(HashingAlgorithm::Sha256),
                Some(PaddingMethod::Pkcs1V1_5),
            ),
        }
    }

    /// The signature of `message`, with one *Sign*: of RSA, as RFC 8017 says; of
    /// ECDSA, in DER, whatever the server answers with; of Ed25519, its 64
    /// bytes.
    ///
    /// `hash` is SHA-256, SHA-384 or SHA-512, and `None` for Ed25519.
    /// `padding` is [`PaddingMethod::Pkcs1V1_5`] or [`PaddingMethod::Pss`] for
    /// RSA, and `None` for the others. The mask of PSS uses the same hash, and
    /// its salt is as long as it. Anything else fails with [`Error::Key`], and
    /// nothing is sent.
    ///
    /// The server hashes the message. One of more than 1 MiB is hashed here,
    /// and signed as [`sign_digest`](Self::sign_digest) does; not for Ed25519,
    /// which has no digest.
    ///
    /// The signature is checked here with the public key before it is given.
    /// One that is not right fails with [`Error::UnexpectedResponse`]: the
    /// private key is of another pair, or the server signs in another way. One
    /// that OpenSSL cannot check fails with [`Error::Key`].
    pub fn sign(
        &self,
        client: &mut Client,
        hash: Option<HashingAlgorithm>,
        padding: Option<PaddingMethod>,
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        client.whole_call(|client| {
            let scheme = self.scheme(hash, padding)?;
            match scheme.hash() {
                Some(hash) if message.len() > WHOLE => {
                    let digest = openssl::hash::hash(hash.digest(), message);
                    let digest = digest.map_err(|error| crypto(&error))?;
                    self.signed(client, scheme, Input::Digest(&digest))
                }
                _ => self.signed(client, scheme, Input::Message(message)),
            }
        })
    }

    /// The signature of a message whose digest with `hash` is `digest`, sent
    /// as *Digested Data*: for a library that hashes by itself. The rest is as
    /// in [`sign`](Self::sign), which is better when the message is at hand:
    /// some servers hash the digest again, and that fails here with
    /// [`Error::UnexpectedResponse`].
    ///
    /// Ed25519 signs messages only.
    pub fn sign_digest(
        &self,
        client: &mut Client,
        hash: HashingAlgorithm,
        padding: Option<PaddingMethod>,
        digest: &[u8],
    ) -> Result<Vec<u8>, Error> {
        client.whole_call(|client| {
            let scheme = self.scheme(Some(hash), padding)?;
            let size = scheme.hash().map(|hash| hash.digest().size());
            if size != Some(digest.len()) {
                return Err(Error::Key(
                    format!("{} bytes are not a digest of {hash:?}", digest.len()).into(),
                ));
            }
            self.signed(client, scheme, Input::Digest(digest))
        })
    }

    /// What `ciphertext` has, with one *Decrypt*: RSA-OAEP, for whoever
    /// encrypted with the public key. The private key must have *Decrypt* in
    /// its *Cryptographic Usage Mask*.
    ///
    /// `hash` is SHA-1, SHA-256, SHA-384 or SHA-512; `mask` is that of MGF1, one
    /// of the same, and `None` for the same as `hash`. Another hash, and a key
    /// that is not RSA, fail with [`Error::Key`], and nothing is sent.
    ///
    /// There is no PKCS#1 v1.5: who can see whether it failed can decrypt what
    /// others encrypted. Nor is there a label.
    pub fn decrypt(
        &self,
        client: &mut Client,
        hash: HashingAlgorithm,
        mask: Option<HashingAlgorithm>,
        ciphertext: &[u8],
    ) -> Result<Secret<Vec<u8>>, Error> {
        client.whole_call(|client| {
            use HashingAlgorithm::{Sha1, Sha256, Sha384, Sha512};
            if self.public.key.id() != Id::RSA {
                return Err(Error::Key("only an RSA key decrypts".into()));
            }
            let mask = mask.unwrap_or(hash);
            for hash in [hash, mask] {
                if !matches!(hash, Sha1 | Sha256 | Sha384 | Sha512) {
                    return Err(Error::Key(
                        format!("RSA-OAEP takes SHA-1, SHA-256, SHA-384 or SHA-512, not {hash:?}")
                            .into(),
                    ));
                }
            }
            let oaep = CryptographicParameters::rsa_oaep(hash, mask, []);
            let answer = client.send(&DecryptRequest {
                unique_identifier: Some(self.private_key.clone()),
                cryptographic_parameters: Some(oaep.map_err(Error::InvalidRequest)?),
                data: Some(Data::from(ciphertext)),
                ..Default::default()
            })?;
            answer
                .data
                .ok_or_else(|| Error::UnexpectedResponse("the KMS's Decrypt has no Data".into()))
        })
    }

    fn signed(
        &self,
        client: &mut Client,
        scheme: Scheme,
        input: Input<'_>,
    ) -> Result<Vec<u8>, Error> {
        let signature =
            self.public
                .sign(client, &self.private_key, scheme, input, scheme.name())?;
        match scheme {
            Scheme::Ecdsa(_, size) => der(&signature, size).map_err(|error| crypto(&error)),
            _ => Ok(signature),
        }
    }

    fn scheme(
        &self,
        hash: Option<HashingAlgorithm>,
        padding: Option<PaddingMethod>,
    ) -> Result<Scheme, Error> {
        let known = match hash {
            Some(HashingAlgorithm::Sha256) => Some(Hash::Sha256),
            Some(HashingAlgorithm::Sha384) => Some(Hash::Sha384),
            Some(HashingAlgorithm::Sha512) => Some(Hash::Sha512),
            _ => None,
        };
        let rsa = self.public.key.id() == Id::RSA;
        Ok(match (known, padding, self.public.curve()) {
            (Some(hash), None, Some((_, size))) => Scheme::Ecdsa(hash, size),
            (Some(hash), Some(PaddingMethod::Pkcs1V1_5), None) if rsa => Scheme::Pkcs1(hash),
            (Some(hash), Some(PaddingMethod::Pss), None) if rsa => Scheme::Pss(hash),
            (None, None, None) if hash.is_none() && self.public.plain.is_some() => Scheme::Whole,
            (_, _, curve) => {
                return Err(Error::Key(format!(
                    "the key does not sign with the hash {} and the padding {}: {}",
                    hash.map_or("none".into(), |hash| format!("{hash:?}")),
                    padding.map_or("none".into(), |padding| format!("{padding:?}")),
                    match (rsa, curve) {
                        (true, _) =>
                            "an RSA key takes SHA-256, SHA-384 or SHA-512, and PKCS#1 v1.5 or PSS",
                        (_, Some(_)) =>
                            "an EC key takes SHA-256, SHA-384 or SHA-512, and no padding",
                        _ => "an Ed25519 key takes neither, and signs messages, not digests",
                    }
                ).into()));
            }
        })
    }
}

/// How the signatures of an algorithm are asked for, read and checked.
#[derive(Clone, Copy)]
pub(crate) enum Scheme {
    /// The size of each of its two numbers.
    Ecdsa(Hash, i32),
    Pkcs1(Hash),
    Pss(Hash),
    /// EdDSA and ML-DSA: the message itself is signed.
    Whole,
}

#[derive(Clone, Copy)]
pub(crate) enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub(crate) fn digest(self) -> MessageDigest {
        match self {
            Hash::Sha256 => MessageDigest::sha256(),
            Hash::Sha384 => MessageDigest::sha384(),
            Hash::Sha512 => MessageDigest::sha512(),
        }
    }

    fn md(self) -> &'static openssl::md::MdRef {
        match self {
            Hash::Sha256 => Md::sha256(),
            Hash::Sha384 => Md::sha384(),
            Hash::Sha512 => Md::sha512(),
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

impl Scheme {
    fn hash(self) -> Option<Hash> {
        match self {
            Scheme::Ecdsa(hash, _) | Scheme::Pkcs1(hash) | Scheme::Pss(hash) => Some(hash),
            Scheme::Whole => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Scheme::Ecdsa(..) => "ECDSA",
            Scheme::Pkcs1(_) => "RSA PKCS#1 v1.5",
            Scheme::Pss(_) => "RSASSA-PSS",
            Scheme::Whole => "EdDSA",
        }
    }

    /// What *Sign* is asked for; `None` for the keys that sign in one way.
    fn parameters(self) -> Option<CryptographicParameters> {
        let made = match self {
            Scheme::Whole => return None,
            Scheme::Ecdsa(hash, _) => CryptographicParameters::ecdsa(hash.kmip()),
            Scheme::Pkcs1(hash) => CryptographicParameters::rsa_pkcs1_v15(hash.kmip()),
            // RFC 7518 3.5 fixes the salt, and what KMIP takes when it is not
            // said is something else.
            Scheme::Pss(hash) => {
                CryptographicParameters::rsa_pss(hash.kmip(), hash.digest().size() as i32)
            }
        };
        Some(made.expect("KMIP signs with SHA-256, SHA-384 and SHA-512"))
    }
}

/// What is signed.
#[derive(Clone, Copy)]
pub(crate) enum Input<'a> {
    /// The server hashes it.
    Message(&'a [u8]),
    /// The digest with the hash of the scheme.
    Digest(&'a [u8]),
}

/// A public key that has been read from the KMS.
pub(crate) struct PublicKey {
    pub(crate) key: PKey<Public>,
    /// Its SubjectPublicKeyInfo.
    pub(crate) der: Vec<u8>,
    pub(crate) plain: Option<&'static Plain>,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} of {} bits", self.key.id(), self.key.bits())
    }
}

impl PublicKey {
    /// Reads the public key `id` with one *Get*.
    pub(crate) fn read(client: &mut Client, id: &Identifier) -> Result<PublicKey, Error> {
        id.outside_a_batch().map_err(Error::InvalidRequest)?;
        // With no Key Format Type: a server gives the format it has, and none
        // is given by every server when asked for it (docs/jwt.md).
        let got = client.get(id).send()?;
        let ManagedObject::PublicKey(block) = &got.object else {
            return Err(Error::Key(
                format!(
                    "the object `{id}` is a {}, not a Public Key",
                    got.object_type
                )
                .into(),
            ));
        };
        Self::of_block(block)
    }

    /// The public key of a *Key Block*, in any of the formats of one.
    pub(crate) fn of_block(block: &KeyBlock) -> Result<PublicKey, Error> {
        let format = block.key_format_type;
        let kmip = block.cryptographic_algorithm.and_then(|kind| kind.known());
        let told = match block.cryptographic_algorithm {
            Some(of) => format!("{format}, of {of}"),
            None => format.to_string(),
        };
        let of_plain = |bytes: &[u8]| {
            let mut all = PLAIN.iter();
            let plain = all.find(|plain| Some(plain.kmip) == kmip && plain.size == bytes.len())?;
            Some(Self::of_info(&[plain.prefix, bytes].concat()))
        };
        let read = match block.key_material() {
            Some(KeyMaterial::TransparentEcPublicKey {
                recommended_curve,
                q_string,
            }) => {
                // INTEROP
                // Date:     2026-12-23
                // Server:   Cosmian KMS 5.30.0
                // Change:   a Q String of an Ed25519 or Ed448 key, by the Cryptographic
                //           Algorithm and its size, is read as the key itself, whatever
                //           its Recommended Curve is. Any other is read by its curve.
                // Reason:   it gives an Ed25519 public key in this format, with a curve
                //           of its own (80000001).
                // Standard: KMIP 2.1 has no Recommended Curve for Ed25519 (3.0 has
                //           CURVE25519PH) and does not say its default Key Format Type.
                // Tested:   `every_format_of_a_public_key` in tests/jws.rs.
                if let Some(key) = of_plain(q_string) {
                    return key;
                }
                transparent_ec(recommended_curve.known(), q_string)
            }
            Some(KeyMaterial::TransparentRsaPublicKey {
                modulus,
                public_exponent,
            }) => transparent_rsa(modulus, public_exponent),
            // INTEROP
            // Date:     2026-12-23
            // Server:   Cosmian KMS 5.30.0
            // Change:   a public key whose Key Format Type is PKCS#8 is read as a
            //           SubjectPublicKeyInfo, as one of X.509 is.
            // Reason:   it gives a SubjectPublicKeyInfo under that name. Other
            //           servers give back so a key that was registered so.
            // Standard: KMIP 2.1 has PKCS#8 for private keys only; a public key in
            //           this structure is X.509 (Key Format Type).
            // Tested:   `every_format_of_a_public_key` in tests/jws.rs.
            Some(KeyMaterial::Bytes(bytes)) => match format.known() {
                Some(KeyFormatType::X509 | KeyFormatType::Pkcs8) => {
                    return Self::of_info(bytes);
                }
                Some(KeyFormatType::Pkcs1) => {
                    Rsa::public_key_from_der_pkcs1(bytes).and_then(PKey::from_rsa)
                }
                Some(KeyFormatType::Raw) => {
                    return of_plain(bytes).unwrap_or_else(|| Err(unreadable(&told)));
                }
                _ => return Err(unreadable(&told)),
            },
            _ => return Err(unreadable(&told)),
        };
        let key = read.map_err(|_| unreadable(&told))?;
        Self::of_key(key)
    }

    /// The key of a SubjectPublicKeyInfo.
    pub(crate) fn of_info(der: &[u8]) -> Result<PublicKey, Error> {
        let plain = PLAIN.iter().find(|plain| {
            der.starts_with(plain.prefix) && der.len() == plain.prefix.len() + plain.size
        });
        let key = PKey::public_key_from_der(der).map_err(|_| match plain {
            Some(plain) if plain.name.contains("-DSA-") || plain.name.starts_with("ML-") => {
                Error::Key(
                    format!(
                        "{} does not read a key of {}: OpenSSL 3.5 or later is needed",
                        openssl::version::version(),
                        plain.name
                    )
                    .into(),
                )
            }
            _ => unreadable("SubjectPublicKeyInfo"),
        })?;
        match plain {
            Some(_) => Ok(PublicKey {
                key,
                der: der.to_vec(),
                plain,
            }),
            None => Self::of_key(key),
        }
    }

    fn of_key(key: PKey<Public>) -> Result<PublicKey, Error> {
        let der = key.public_key_to_der().map_err(|error| crypto(&error))?;
        Ok(PublicKey {
            key,
            der,
            plain: None,
        })
    }

    /// Its curve, if it is one of the three of NIST that sign here, and the
    /// size of each of the two numbers of its signatures.
    pub(crate) fn curve(&self) -> Option<(Nid, i32)> {
        let curve = self.key.ec_key().ok()?.group().curve_name()?;
        let size = match curve {
            Nid::X9_62_PRIME256V1 => 32,
            Nid::SECP384R1 => 48,
            Nid::SECP521R1 => 66,
            _ => return None,
        };
        Some((curve, size))
    }

    /// Refuses an RSA key that is too short.
    pub(crate) fn long_enough(&self) -> Result<(), Error> {
        if self.key.id() == Id::RSA && self.key.bits() < MIN_RSA_BITS {
            return Err(Error::Key(format!(
                "the key is an RSA key of {} bits, and it takes one of {MIN_RSA_BITS} or more to \
                 sign",
                self.key.bits()
            ).into()));
        }
        Ok(())
    }

    /// One *Sign* of `input` with `private_key`, checked here: of ECDSA, R and
    /// S, each of the size of the curve. `algorithm` is for the error.
    pub(crate) fn sign(
        &self,
        client: &mut Client,
        private_key: &Identifier,
        scheme: Scheme,
        input: Input<'_>,
        algorithm: &str,
    ) -> Result<Vec<u8>, Error> {
        (private_key.outside_a_batch()).map_err(Error::InvalidRequest)?;
        let (data, digested_data) = match input {
            Input::Message(message) => (Some(Data::from(message)), None),
            Input::Digest(digest) => (None, Some(digest.to_vec())),
        };
        let answer = client.send(&SignRequest {
            unique_identifier: Some(private_key.clone()),
            cryptographic_parameters: scheme.parameters(),
            data,
            digested_data,
            ..Default::default()
        })?;
        let signature = answer.signature_data.ok_or_else(|| {
            Error::UnexpectedResponse("the KMS's Sign has no Signature Data".into())
        })?;
        self.checked(signature, private_key, scheme, input, algorithm)
    }

    /// The signature the server gave, if it is one of `input` and this key.
    fn checked(
        &self,
        signature: Vec<u8>,
        private_key: &Identifier,
        scheme: Scheme,
        input: Input<'_>,
        algorithm: &str,
    ) -> Result<Vec<u8>, Error> {
        let read = match scheme {
            // DER, which most servers answer with, or R and S as JWS has them.
            Scheme::Ecdsa(_, size) => [fixed(&signature, size), Some(signature)],
            // As long as the modulus (RFC 8017 §8): a server that writes it as a
            // number leaves out its leading zeros.
            Scheme::Pkcs1(_) | Scheme::Pss(_) => {
                let missing = self.key.size().saturating_sub(signature.len());
                [Some([vec![0; missing], signature].concat()), None]
            }
            _ => [Some(signature), None],
        };
        let mut unchecked = None;
        for signature in read.into_iter().flatten() {
            match self.is_valid(scheme, input, &signature) {
                Ok(true) => return Ok(signature),
                Ok(false) => {}
                Err(why) => unchecked = Some(why),
            }
        }
        Err(match unchecked {
            Some(why) => Error::Key(
                format!(
                    "the signature the KMS made with the key `{private_key}` could not be checked \
                 here, and is not given: OpenSSL failed: {why}"
                )
                .into(),
            ),
            None => Error::UnexpectedResponse(format!(
                "the signature the KMS made with the key `{private_key}` is not one of \
                 {algorithm} of the public key: either they are not of the same pair, or the \
                 server signs in another way{}",
                match input {
                    Input::Message(_) => "",
                    Input::Digest(_) => " (some hash the Digested Data again)",
                }
            )),
        })
    }

    /// Whether `signature`, of ECDSA as R and S, is of `input` and this key.
    pub(crate) fn is_valid(
        &self,
        scheme: Scheme,
        input: Input<'_>,
        signature: &[u8],
    ) -> Result<bool, ErrorStack> {
        let hashed;
        let digest = match (scheme.hash(), input) {
            (Some(hash), Input::Message(message)) => {
                hashed = openssl::hash::hash(hash.digest(), message)?;
                &*hashed
            }
            (_, Input::Message(bytes) | Input::Digest(bytes)) => bytes,
        };
        let rsa = |hash: Hash, padding: Padding| -> Result<bool, ErrorStack> {
            let mut context = PkeyCtx::new(&self.key)?;
            context.verify_init()?;
            context.set_rsa_padding(padding)?;
            context.set_signature_md(hash.md())?;
            if padding == Padding::PKCS1_PSS {
                context.set_rsa_mgf1_md(hash.md())?;
                context.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
            }
            context.verify(digest, signature).or_else(not_one)
        };
        match scheme {
            Scheme::Ecdsa(_, size) => {
                if signature.len() != 2 * size as usize {
                    return Ok(false);
                }
                let mut context = PkeyCtx::new(&self.key)?;
                context.verify_init()?;
                context
                    .verify(digest, &der(signature, size)?)
                    .or_else(not_one)
            }
            Scheme::Pkcs1(hash) => rsa(hash, Padding::PKCS1),
            Scheme::Pss(hash) => rsa(hash, Padding::PKCS1_PSS),
            Scheme::Whole => {
                Verifier::new_without_digest(&self.key)?.verify_oneshot(signature, digest)
            }
        }
    }
}

/// What a check of a signature that ended in an error of OpenSSL's says:
/// `false`, that it is not a signature of the key, or the error, that it could
/// not be checked. For the PKCS#11 module too.
///
/// OpenSSL says that a signature is not one (another padding, a number over the
/// order) with an error of the code that read it, and since 3.5 with one of its
/// own for every signature that is wrong.
#[doc(hidden)]
pub fn not_one(why: ErrorStack) -> Result<bool, ErrorStack> {
    // `ERR_LIB_*` of openssl/err.h: BN, RSA, ASN1, EC and ECDSA; and EVP, with
    // `EVP_R_PROVIDER_SIGNATURE_FAILURE`.
    const OF_THE_SIGNATURE: [i32; 5] = [3, 4, 13, 16, 42];
    const WRONG: (i32, i32) = (6, 234);
    let all = why.errors();
    let of_it = |error: &openssl::error::Error| OF_THE_SIGNATURE.contains(&error.library_code());
    let wrong =
        |error: &openssl::error::Error| (error.library_code(), error.reason_code()) == WRONG;
    match all.iter().any(of_it) || (!all.is_empty() && all.iter().all(wrong)) {
        true => Ok(false),
        false => Err(why),
    }
}

pub(crate) fn crypto(error: &ErrorStack) -> Error {
    Error::Key(format!("OpenSSL failed: {error}").into())
}

/// R and S, each of `size` bytes, in DER.
fn der(both: &[u8], size: i32) -> Result<Vec<u8>, ErrorStack> {
    let (r, s) = both.split_at(size as usize);
    EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?.to_der()
}

/// A key whose public half is a string of bytes, which JOSE writes as it is.
pub(crate) struct Plain {
    kmip: CryptographicAlgorithm,
    /// Its name in JOSE, if it is there: the curve of an Ed25519 key, the algorithm of
    /// an ML-DSA one.
    pub(crate) name: &'static str,
    /// What its SubjectPublicKeyInfo has before those bytes.
    pub(crate) prefix: &'static [u8],
    pub(crate) size: usize,
}

const PLAIN: [Plain; 22] = [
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
        kmip: CryptographicAlgorithm::X25519,
        name: "X25519",
        prefix: &[48, 42, 48, 5, 6, 3, 43, 101, 110, 3, 33, 0],
        size: 32,
    },
    Plain {
        kmip: CryptographicAlgorithm::X448,
        name: "X448",
        prefix: &[48, 66, 48, 5, 6, 3, 43, 101, 111, 3, 57, 0],
        size: 56,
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
    // RFC 9935.
    Plain {
        kmip: CryptographicAlgorithm::MlKem512,
        name: "ML-KEM-512",
        prefix: b"\x30\x82\x03\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x01\x03\x82\x03\x21\x00",
        size: 800,
    },
    Plain {
        kmip: CryptographicAlgorithm::MlKem768,
        name: "ML-KEM-768",
        prefix: b"\x30\x82\x04\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x02\x03\x82\x04\xa1\x00",
        size: 1184,
    },
    Plain {
        kmip: CryptographicAlgorithm::MlKem1024,
        name: "ML-KEM-1024",
        prefix: b"\x30\x82\x06\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x03\x03\x82\x06\x21\x00",
        size: 1568,
    },
    // RFC 9909.
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaSha2_128s,
        name: "SLH-DSA-SHA2-128s",
        prefix: b"\x30\x30\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x14\x03\x21\x00",
        size: 32,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaSha2_128f,
        name: "SLH-DSA-SHA2-128f",
        prefix: b"\x30\x30\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x15\x03\x21\x00",
        size: 32,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaSha2_192s,
        name: "SLH-DSA-SHA2-192s",
        prefix: b"\x30\x40\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x16\x03\x31\x00",
        size: 48,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaSha2_192f,
        name: "SLH-DSA-SHA2-192f",
        prefix: b"\x30\x40\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x17\x03\x31\x00",
        size: 48,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaSha2_256s,
        name: "SLH-DSA-SHA2-256s",
        prefix: b"\x30\x50\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x18\x03\x41\x00",
        size: 64,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaSha2_256f,
        name: "SLH-DSA-SHA2-256f",
        prefix: b"\x30\x50\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x19\x03\x41\x00",
        size: 64,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaShake128s,
        name: "SLH-DSA-SHAKE-128s",
        prefix: b"\x30\x30\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1a\x03\x21\x00",
        size: 32,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaShake128f,
        name: "SLH-DSA-SHAKE-128f",
        prefix: b"\x30\x30\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1b\x03\x21\x00",
        size: 32,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaShake192s,
        name: "SLH-DSA-SHAKE-192s",
        prefix: b"\x30\x40\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1c\x03\x31\x00",
        size: 48,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaShake192f,
        name: "SLH-DSA-SHAKE-192f",
        prefix: b"\x30\x40\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1d\x03\x31\x00",
        size: 48,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaShake256s,
        name: "SLH-DSA-SHAKE-256s",
        prefix: b"\x30\x50\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1e\x03\x41\x00",
        size: 64,
    },
    Plain {
        kmip: CryptographicAlgorithm::SlhDsaShake256f,
        name: "SLH-DSA-SHAKE-256f",
        prefix: b"\x30\x50\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x1f\x03\x41\x00",
        size: 64,
    },
];

/// The algorithm of a SubjectPublicKeyInfo of those whose key is only bytes.
pub(crate) fn plain_algorithm(der: &[u8]) -> Option<CryptographicAlgorithm> {
    let mut all = PLAIN.iter();
    let found = all.find(|plain| {
        der.starts_with(plain.prefix) && der.len() == plain.prefix.len() + plain.size
    });
    found.map(|plain| plain.kmip)
}

/// R and S of an ECDSA signature in DER, each written with `size` bytes.
fn fixed(der: &[u8], size: i32) -> Option<Vec<u8>> {
    let signature = EcdsaSig::from_der(der).ok()?;
    let mut both = signature.r().to_vec_padded(size).ok()?;
    both.extend(signature.s().to_vec_padded(size).ok()?);
    Some(both)
}

/// The group of a curve of KMIP, which OpenSSL knows by another name.
fn group_of(curve: Option<RecommendedCurve>) -> Result<EcGroup, ErrorStack> {
    let name = curve.map_or("", |curve| curve.name());
    let name = match name {
        "P-192" => "prime192v1".to_string(),
        "P-224" => "secp224r1".to_string(),
        "P-256" => "prime256v1".to_string(),
        "P-384" => "secp384r1".to_string(),
        "P-521" => "secp521r1".to_string(),
        "B-163" => "sect163r2".to_string(),
        name => {
            let starts = [
                ("K-", "sect", "k1"),
                ("B-", "sect", "r1"),
                ("BRAINPOOLP", "brainpoolP", ""),
                ("ANSIX9P", "prime", ""),
                ("ANSIX9C2", "c2", ""),
                ("", "", ""),
            ];
            let mut all = starts.iter().filter_map(|(kmip, start, end)| {
                let rest = name.strip_prefix(kmip)?.to_lowercase();
                Some(format!("{start}{rest}{end}"))
            });
            all.next().unwrap_or_default()
        }
    };
    EcGroup::from_curve_name(Asn1Object::from_str(&name)?.nid())
}

fn transparent_ec(
    curve: Option<RecommendedCurve>,
    point: &[u8],
) -> Result<PKey<Public>, ErrorStack> {
    let group = group_of(curve)?;
    let point = EcPoint::from_bytes(&group, point, &mut *BigNumContext::new()?)?;
    PKey::from_ec_key(EcKey::from_public_key(&group, &point)?)
}

/// The private key whose number is `d`, with its public point, which KMIP does
/// not give.
pub(crate) fn transparent_ec_private(
    curve: Option<RecommendedCurve>,
    d: &[u8],
) -> Result<PKey<Private>, ErrorStack> {
    let group = group_of(curve)?;
    // Erased when it is dropped.
    let mut number = BigNum::new_secure()?;
    number.copy_from_slice(d)?;
    number.set_const_time();
    let mut point = EcPoint::new(&group)?;
    point.mul_generator2(&group, &number, &mut *BigNumContext::new_secure()?)?;
    let key = EcKey::from_private_components(&group, &number, &point)?;
    key.check_key()?;
    PKey::from_ec_key(key)
}

fn transparent_rsa(modulus: &[u8], exponent: &[u8]) -> Result<PKey<Public>, ErrorStack> {
    let (modulus, exponent) = (BigNum::from_slice(modulus)?, BigNum::from_slice(exponent)?);
    PKey::from_rsa(Rsa::from_public_components(modulus, exponent)?)
}

fn unreadable(format: &str) -> Error {
    Error::Key(
        format!("the public key came in the format {format}, and no public key can be read in it")
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every curve of KMIP has its name in OpenSSL, but for those that it does not
    /// have as a group.
    #[test]
    fn every_curve_has_its_name_in_openssl() {
        let named = |curve: &RecommendedCurve| match group_of(Some(*curve)) {
            Ok(_) => true,
            // Its name is known: a build of OpenSSL may lack the curve.
            Err(error) => !error.to_string().contains("unknown object name"),
        };
        let without: Vec<_> = (1..=0x4d)
            .filter_map(RecommendedCurve::from_value)
            .filter(|curve| !named(curve))
            .map(|curve| curve.name())
            .collect();
        let expected = [
            "CURVE25519",
            "CURVE448",
            "ANSIX9C2PNB176W1",
            "ANSIX9C2TNB191V4",
            "ANSIX9C2TNB191V5",
            "ANSIX9C2TNB239V4",
            "ANSIX9C2TNB239V5",
            "CURVE25519PH",
            "CURVE448PH",
        ];
        assert_eq!(without, expected);
        let size = |curve| group_of(Some(curve)).unwrap().degree();
        assert_eq!(size(RecommendedCurve::P224), 224);
        assert_eq!(size(RecommendedCurve::P521), 521);
        assert_eq!(size(RecommendedCurve::Secp256k1), 256);
        assert_eq!(size(RecommendedCurve::Brainpoolp384r1), 384);
        assert!(group_of(None).is_err());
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

    /// What OpenSSL cannot check is not said to be the fault of the server.
    #[test]
    fn a_signature_that_cannot_be_checked_is_not_a_wrong_one() {
        // A provider that failed and did not say why.
        assert!(not_one(ErrorStack::get()).is_err());
        let checked = |public: &[u8], scheme, size| {
            let key = PublicKey::of_info(public).unwrap();
            let why = key.checked(
                vec![1; size],
                &"key-1".into(),
                scheme,
                Input::Digest(&[7; 32]),
                "any",
            );
            why.unwrap_err()
        };
        // The FIPS provider has no X25519.
        if let Ok(other) = PKey::generate_x25519() {
            let why = checked(
                &other.public_key_to_der().unwrap(),
                Scheme::Ecdsa(Hash::Sha256, 32),
                64,
            );
            assert!(
                matches!(&why, Error::Key(why) if why.message.contains("could not be checked here"))
            );
        }

        let group = openssl::ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = openssl::ec::EcKey::generate(&group).unwrap();
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        for (public, scheme, size) in [
            (
                ec.public_key_to_der().unwrap(),
                Scheme::Ecdsa(Hash::Sha256, 32),
                64,
            ),
            (
                rsa.public_key_to_der().unwrap(),
                Scheme::Pkcs1(Hash::Sha256),
                256,
            ),
            (
                rsa.public_key_to_der().unwrap(),
                Scheme::Pss(Hash::Sha256),
                256,
            ),
            // As no RSA key signs.
            (
                rsa.public_key_to_der().unwrap(),
                Scheme::Pss(Hash::Sha256),
                300,
            ),
        ] {
            let why = checked(&public, scheme, size);
            assert!(matches!(why, Error::UnexpectedResponse(_)), "{why}");
        }
    }

    /// ECDSA is checked by the provider of OpenSSL in use, and answers what
    /// the function before it, which goes round the providers, does: `false`,
    /// and no error, for numbers that no signature has.
    #[test]
    #[expect(clippy::disallowed_methods, reason = "the function to compare with")]
    fn a_signature_of_a_curve_that_is_not_one_is_false() {
        for (curve, size) in [
            (Nid::X9_62_PRIME256V1, 32),
            (Nid::SECP384R1, 48),
            (Nid::SECP521R1, 66),
        ] {
            let group = EcGroup::from_curve_name(curve).unwrap();
            let private = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
            let key = PublicKey::of_info(&private.public_key_to_der().unwrap()).unwrap();
            let mut context = BigNumContext::new().unwrap();
            let mut order = BigNum::new().unwrap();
            group.order(&mut order, &mut context).unwrap();
            let order = order.to_vec_padded(size).unwrap();
            let zero = vec![0; order.len()];
            let most = vec![0xff; order.len()];
            // Empty, shorter than the curve, and longer: that one is cut.
            for length in [0, 1, 20, 32, 48, 64, 100] {
                let digest = vec![0xa5; length];
                let mut signing = PkeyCtx::new(&private).unwrap();
                signing.sign_init().unwrap();
                let mut signature = Vec::new();
                signing.sign_to_vec(&digest, &mut signature).unwrap();
                let signature = fixed(&signature, size).unwrap();
                let (r, s) = signature.split_at(order.len());
                for (r, s, expected) in [
                    (r, s, true),
                    (s, r, false),
                    (&zero[..], s, false),
                    (r, &zero[..], false),
                    (&zero[..], &zero[..], false),
                    (&order[..], s, false),
                    (r, &order[..], false),
                    (&most[..], s, false),
                    (r, &most[..], false),
                ] {
                    let both = [r, s].concat();
                    let answer = key.is_valid(
                        Scheme::Ecdsa(Hash::Sha256, size),
                        Input::Digest(&digest),
                        &both,
                    );
                    assert_eq!(answer.unwrap(), expected, "{curve:?} {length} {both:x?}");
                    let before = EcdsaSig::from_der(&der(&both, size).unwrap())
                        .unwrap()
                        .verify(&digest, &key.key.ec_key().unwrap());
                    assert_eq!(before.unwrap(), expected, "{curve:?} {length} {both:x?}");
                }
            }
        }
    }
}
