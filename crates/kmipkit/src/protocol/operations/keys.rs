//! The requests that create a key, or a pair, of one kind: with its
//! algorithm, its length and the least it needs to be used for what it is for.

use super::{CreateKeyPairRequest, CreateRequest, DerivationParameters, DeriveKeyRequest};
use crate::protocol::attributes::{
    Attribute, CryptographicDomainParameters, CryptographicParameters,
};
use crate::protocol::{Enumerated, Error, Identifier};
use crate::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod, Enumeration as _,
    HashingAlgorithm, ObjectType, RecommendedCurve, Tag,
};

/// What a new key is for, which decides its *Cryptographic Usage Mask*: what
/// that needs, and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyPurpose {
    /// To encrypt and decrypt data. Of a pair, the public key encrypts and the
    /// private one decrypts.
    Encrypt,
    /// To wrap and unwrap other keys. Of a pair, the public key wraps and the
    /// private one unwraps.
    Wrap,
    /// To sign, with the private key, and to verify, with the public one.
    Sign,
    /// To agree on a secret with the key of another: *Key Agreement*, and
    /// *Derive Key*, the operation of KMIP that does it.
    KeyAgreement,
}

/// How a key is wrapped with an AES one: what its *Cryptographic Parameters* say, the
/// same in the wrapping key, in the *Get* that asks for a key wrapped and in the
/// *Register* or the *Import* of it. KMIP lets a server refuse those that the wrapping
/// key does not have (KMIP 2.1 7.18).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum WrapMode {
    /// AES Key Wrap with padding (RFC 5649), which takes a key of any size, and is what
    /// [`CreateRequest::aes_key`] gives a key to wrap.
    #[default]
    Padded,
    /// AES Key Wrap (RFC 3394), which takes a key of 16 bytes or more, in eights.
    Unpadded,
    /// It is not said, and the server takes what the wrapping key says: for a key that is
    /// not of AES, or a server that refuses the other two.
    OfTheKey,
}

impl WrapMode {
    pub(crate) fn parameters(self) -> Option<CryptographicParameters> {
        match self {
            WrapMode::Padded => Some(CryptographicParameters::aes_key_wrap(true)),
            WrapMode::Unpadded => Some(CryptographicParameters::aes_key_wrap(false)),
            WrapMode::OfTheKey => None,
        }
    }
}

fn invalid(tag: Tag, reason: impl Into<String>) -> Error {
    Error::Invalid {
        tag: tag.into(),
        reason: reason.into(),
    }
}

fn not_for(what: &str, purposes: &str) -> Error {
    invalid(
        Tag::CryptographicUsageMask,
        format!("{what} is made for {purposes}"),
    )
}

/// The length that every key of an algorithm has, for the algorithms that are
/// of one size and whose name does not say it.
fn length_of(algorithm: CryptographicAlgorithm) -> Option<i32> {
    use CryptographicAlgorithm as A;
    match algorithm {
        A::Ed25519 | A::X25519 => Some(256),
        A::Ed448 | A::X448 => Some(448),
        _ => None,
    }
}

/// The *Cryptographic Length* of a curve: the number in its published name
/// (KMIP 3.0, *Create Key Pair*). `None` if its name is not of that kind.
fn length_of_curve(curve: RecommendedCurve) -> Option<i32> {
    let of = |prefix: &&str| curve.name().strip_prefix(prefix);
    let named = [
        "P-",
        "K-",
        "B-",
        "SECP",
        "SECT",
        "BRAINPOOLP",
        "ANSIX9P",
        "ANSIX9C2PNB",
        "ANSIX9C2TNB",
    ];
    let number = named.iter().find_map(of)?;
    let end = number.find(|c: char| !c.is_ascii_digit());
    number[..end.unwrap_or(number.len())].parse().ok()
}

fn algorithm_and_length(
    algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
    length: Option<i32>,
) -> Vec<Attribute> {
    let mut all = vec![Attribute::CryptographicAlgorithm(algorithm.into())];
    all.extend(length.map(Attribute::CryptographicLength));
    all
}

fn secret(
    algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
    length: i32,
    usage: CryptographicUsageMask,
) -> CreateRequest {
    let mut attributes = algorithm_and_length(algorithm, Some(length));
    attributes.push(Attribute::CryptographicUsageMask(usage));
    CreateRequest {
        object_type: ObjectType::SymmetricKey.into(),
        attributes,
        protection_storage_masks: None,
    }
}

fn pair(
    common: Vec<Attribute>,
    private: CryptographicUsageMask,
    public: CryptographicUsageMask,
) -> CreateKeyPairRequest {
    CreateKeyPairRequest {
        common_attributes: Some(common),
        private_key_attributes: Some(vec![Attribute::CryptographicUsageMask(private)]),
        public_key_attributes: Some(vec![Attribute::CryptographicUsageMask(public)]),
        ..CreateKeyPairRequest::default()
    }
}

/// The keys of one kind, ready to create: what
/// [`Client::create_aes_key`](crate::Client::create_aes_key),
/// [`create_symmetric_key`](crate::Client::create_symmetric_key) and
/// [`create_hmac_key`](crate::Client::create_hmac_key) send.
impl CreateRequest {
    /// An AES key of `length` bits to [`Encrypt`](KeyPurpose::Encrypt) or to
    /// [`Wrap`](KeyPurpose::Wrap). Fails for another purpose, or if `length` is
    /// not 128, 192 or 256.
    ///
    /// One to wrap says how: its *Cryptographic Parameters* are those of AES Key Wrap
    /// with padding ([`WrapMode::Padded`]). To wrap another way, the program adds those
    /// too.
    pub fn aes_key(length: i32, purpose: KeyPurpose) -> Result<CreateRequest, Error> {
        if !matches!(length, 128 | 192 | 256) {
            return Err(invalid(
                Tag::CryptographicLength,
                format!("an AES key has 128, 192 or 256 bits, and not {length}"),
            ));
        }
        CreateRequest::symmetric_key(CryptographicAlgorithm::Aes, length, purpose)
    }

    /// A key of any symmetric algorithm to [`Encrypt`](KeyPurpose::Encrypt) or to
    /// [`Wrap`](KeyPurpose::Wrap), for those that have no function of their own.
    /// Neither the length nor what the algorithm can do is checked: the server
    /// says it. An AES one to wrap says how, as [`aes_key`](CreateRequest::aes_key)
    /// does. Fails for another purpose, and for an algorithm of HMAC: a key for its
    /// codes is one of [`hmac_key`](CreateRequest::hmac_key).
    pub fn symmetric_key(
        algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
        length: i32,
        purpose: KeyPurpose,
    ) -> Result<CreateRequest, Error> {
        use CryptographicUsageMask as U;
        let algorithm = algorithm.into();
        let hmac = (algorithm.known()).is_some_and(|known| known.name().starts_with("HMAC"));
        let usage = match purpose {
            KeyPurpose::Encrypt if !hmac => U::ENCRYPT | U::DECRYPT,
            KeyPurpose::Wrap if !hmac => U::WRAP_KEY | U::UNWRAP_KEY,
            _ => {
                return Err(invalid(
                    Tag::CryptographicUsageMask,
                    "a symmetric key is made for encrypting or wrapping: \
                     for HMAC codes there is the call that creates an HMAC key",
                ));
            }
        };
        let mut request = secret(algorithm, length, usage);
        if purpose == KeyPurpose::Wrap && algorithm == CryptographicAlgorithm::Aes {
            let how = WrapMode::default().parameters();
            (request.attributes).extend(how.map(Attribute::CryptographicParameters));
        }
        Ok(request)
    }

    /// A key of `length` bits to make and verify HMAC codes with
    /// `hashing_algorithm`. Fails if KMIP has no HMAC with that hash, or if
    /// `length` is less than 112 (NIST SP 800-131A) or not in whole bytes.
    pub fn hmac_key(
        hashing_algorithm: HashingAlgorithm,
        length: i32,
    ) -> Result<CreateRequest, Error> {
        use CryptographicUsageMask as U;
        let algorithm = CryptographicAlgorithm::hmac(hashing_algorithm)?;
        if length < 112 || length % 8 != 0 {
            return Err(invalid(
                Tag::CryptographicLength,
                format!("a key of HMAC has 112 bits or more, in whole bytes, and not {length}"),
            ));
        }
        Ok(secret(algorithm, length, U::MAC_GENERATE | U::MAC_VERIFY))
    }
}

/// The pairs of one kind, ready to create: what
/// [`Client::create_rsa_key_pair`](crate::Client::create_rsa_key_pair),
/// [`create_ec_key_pair`](crate::Client::create_ec_key_pair),
/// [`create_key_pair`](crate::Client::create_key_pair) and
/// [`create_key_pair_of`](crate::Client::create_key_pair_of) send.
impl CreateKeyPairRequest {
    /// An RSA pair of `length` bits to [`Sign`](KeyPurpose::Sign), to
    /// [`Encrypt`](KeyPurpose::Encrypt) or to [`Wrap`](KeyPurpose::Wrap). Fails
    /// for another purpose, or if `length` is not from 2048 to 16384, in whole
    /// bytes.
    pub fn rsa(length: i32, purpose: KeyPurpose) -> Result<CreateKeyPairRequest, Error> {
        if !(2048..=16384).contains(&length) || length % 8 != 0 {
            return Err(invalid(
                Tag::CryptographicLength,
                format!(
                    "an RSA pair is made of 2048 to 16384 bits, in whole bytes, and not of {length}"
                ),
            ));
        }
        if purpose == KeyPurpose::KeyAgreement {
            return Err(not_for("an RSA pair", "signing, encrypting or wrapping"));
        }
        let algorithm = CryptographicAlgorithm::Rsa;
        CreateKeyPairRequest::key_pair(algorithm, length, purpose)
    }

    /// A pair of any algorithm, each of whose keys can only do its part of
    /// `purpose`, for those that have no function of their own. Neither the
    /// length nor what the algorithm can do is checked: the server says it. None
    /// of the purposes of today is refused.
    pub fn key_pair(
        algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
        length: i32,
        purpose: KeyPurpose,
    ) -> Result<CreateKeyPairRequest, Error> {
        use CryptographicUsageMask as U;
        let (private, public) = match purpose {
            KeyPurpose::Sign => (U::SIGN, U::VERIFY),
            KeyPurpose::Encrypt => (U::DECRYPT, U::ENCRYPT),
            KeyPurpose::Wrap => (U::UNWRAP_KEY, U::WRAP_KEY),
            KeyPurpose::KeyAgreement => {
                let both = U::KEY_AGREEMENT | U::DERIVE_KEY;
                (both, both)
            }
        };
        let common = algorithm_and_length(algorithm, Some(length));
        Ok(pair(common, private, public))
    }

    /// A pair of the elliptic curve `curve` to [`Sign`](KeyPurpose::Sign) or for
    /// [`KeyAgreement`](KeyPurpose::KeyAgreement). It says the curve and the
    /// length, which is the number in its name. Fails for another purpose, for a
    /// curve of less than 224 bits (NIST SP 800-131A), and for one whose length
    /// its name does not say: for Curve25519 and Curve448 in KMIP 3.0, see
    /// [`of`](CreateKeyPairRequest::of); in 2.x a pair of *ECDH* of 256 bits with
    /// the curve is the way, with `create_key_pair`.
    pub fn ec(curve: RecommendedCurve, purpose: KeyPurpose) -> Result<CreateKeyPairRequest, Error> {
        use CryptographicUsageMask as U;
        let length = length_of_curve(curve).filter(|length| *length >= 224);
        let length = length.ok_or_else(|| {
            invalid(
                Tag::RecommendedCurve,
                format!(
                    "{} is not a curve of 224 bits or more that has its length in its name",
                    curve.name()
                ),
            )
        })?;
        let (algorithm, private, public) = match purpose {
            KeyPurpose::Sign => (CryptographicAlgorithm::Ec, U::SIGN, U::VERIFY),
            KeyPurpose::KeyAgreement => {
                let both = U::KEY_AGREEMENT | U::DERIVE_KEY;
                (CryptographicAlgorithm::Ecdh, both, both)
            }
            _ => {
                return Err(not_for(
                    "a pair of a curve",
                    "signing or agreeing on a secret",
                ));
            }
        };
        let mut common = algorithm_and_length(algorithm, Some(length));
        common.push(Attribute::CryptographicDomainParameters(
            CryptographicDomainParameters::curve(curve),
        ));
        Ok(pair(common, private, public))
    }

    /// A pair of an algorithm whose name says all but the purpose, which is only
    /// one: Ed25519, Ed448, ML-DSA and SLH-DSA sign; X25519 and X448 agree on a
    /// secret; ML-KEM, X25519MLKEM768 and SECP256R1MLKEM768 encapsulate one, and
    /// KMIP has no usage for that, so both keys have *Key Agreement*. The
    /// post-quantum ones go without a length, as KMIP 3.0 asks. Fails for any
    /// other algorithm.
    pub fn of(algorithm: CryptographicAlgorithm) -> Result<CreateKeyPairRequest, Error> {
        use CryptographicAlgorithm as A;
        use CryptographicUsageMask as U;
        let name = algorithm.name();
        let signs = ["ML-DSA-", "Hash-ML-DSA-", "SLH-DSA-", "Hash-SLH-DSA-"];
        let (private, public) = match algorithm {
            A::Ed25519 | A::Ed448 => (U::SIGN, U::VERIFY),
            _ if signs.iter().any(|family| name.starts_with(family)) => (U::SIGN, U::VERIFY),
            A::X25519 | A::X448 => {
                let both = U::KEY_AGREEMENT | U::DERIVE_KEY;
                (both, both)
            }
            A::MlKem512 | A::MlKem768 | A::MlKem1024 | A::X25519mlkem768 | A::Secp256r1mlkem768 => {
                (U::KEY_AGREEMENT, U::KEY_AGREEMENT)
            }
            _ => {
                return Err(invalid(
                    Tag::CryptographicAlgorithm,
                    format!("a pair of {name} needs more than its algorithm"),
                ));
            }
        };
        let common = algorithm_and_length(algorithm, length_of(algorithm));
        Ok(pair(common, private, public))
    }
}

/// How many rounds of PBKDF2 a password gets if the program does not say: what
/// OWASP advises for HMAC-SHA-256 (Password Storage Cheat Sheet, since 2023), so
/// that each guess of who steals the key costs that many. It does not change in
/// a later version: the same password would give another key.
pub const PBKDF2_ITERATIONS: i32 = 600_000;

/// The least that NIST SP 800-132 (5.2) takes.
const LEAST_ITERATIONS: i32 = 1_000;
/// The least salt that NIST SP 800-132 (5.1) takes, 128 bits.
const LEAST_SALT: usize = 16;

/// The *Cryptographic Parameters* of a derivation with HMAC of `hash`, SHA-256 if
/// it is not said.
fn hmac_of(hash: Option<HashingAlgorithm>) -> Result<Option<CryptographicParameters>, Error> {
    let hash = hash.unwrap_or(HashingAlgorithm::Sha256);
    if hash == HashingAlgorithm::Sha1 {
        return Err(invalid(
            Tag::HashingAlgorithm,
            "a new key is not derived with SHA-1, but with SHA-256: for a key that exists \
             already, make the Derive Key field by field",
        ));
    }
    CryptographicAlgorithm::hmac(hash)?;
    Ok(Some(CryptographicParameters::new().hashing_algorithm(hash)))
}

/// An AES key derived from an object of the server.
fn derived(
    from: Identifier,
    length: i32,
    purpose: KeyPurpose,
    method: DerivationMethod,
    parameters: DerivationParameters,
) -> Result<DeriveKeyRequest, Error> {
    Ok(DeriveKeyRequest {
        object_type: ObjectType::SymmetricKey.into(),
        unique_identifiers: vec![from],
        derivation_method: method.into(),
        derivation_parameters: parameters,
        attributes: CreateRequest::aes_key(length, purpose)?.attributes,
    })
}

/// The keys derived from another, ready to ask for: what
/// [`Client::derive_aes_key_hkdf`](crate::Client::derive_aes_key_hkdf) and
/// [`Client::derive_aes_key_pbkdf2`](crate::Client::derive_aes_key_pbkdf2) send.
impl DeriveKeyRequest {
    /// An AES key of `length` bits for `purpose`, derived with HKDF (RFC 5869)
    /// from the key or the secret `from` of the server. `salt` and `info` may be
    /// empty. `info` says what this key is for: `purpose` is not part of what is
    /// derived, so each use needs its own, or the keys have the same bytes.
    /// The hash is SHA-256 if it is not said.
    ///
    /// Fails for a length or a purpose that
    /// [`CreateRequest::aes_key`] refuses, for SHA-1, and for a hash that KMIP
    /// has no HMAC with.
    pub fn aes_hkdf(
        from: impl Into<Identifier>,
        length: i32,
        purpose: KeyPurpose,
        salt: impl Into<Vec<u8>>,
        info: impl Into<Vec<u8>>,
        hash: Option<HashingAlgorithm>,
    ) -> Result<DeriveKeyRequest, Error> {
        let (salt, info) = (salt.into(), info.into());
        let parameters = DerivationParameters {
            cryptographic_parameters: hmac_of(hash)?,
            salt: (!salt.is_empty()).then_some(salt),
            derivation_data: (!info.is_empty())
                .then(|| info.into())
                .into_iter()
                .collect(),
            ..DerivationParameters::default()
        };
        let method = DerivationMethod::Hkdf;
        derived(from.into(), length, purpose, method, parameters)
    }

    /// An AES key of `length` bits for `purpose`, derived with PBKDF2 (RFC 8018)
    /// from a password that the server has as the *Secret Data* `password`: KMIP
    /// takes an object, and not the text. `salt` is of 16 bytes or more, at random,
    /// and is kept to derive the same key again. `iterations` is
    /// [`PBKDF2_ITERATIONS`] if it is not said, and the hash SHA-256.
    ///
    /// > **Warning**: with fewer iterations than today's advice, 600,000 with
    /// > SHA-256, a password is guessed sooner. Say another number only for a key
    /// > that was derived with it.
    ///
    /// Fails as [`aes_hkdf`](Self::aes_hkdf) does, for a shorter salt and for less
    /// than 1,000 iterations (NIST SP 800-132).
    pub fn aes_pbkdf2(
        password: impl Into<Identifier>,
        length: i32,
        purpose: KeyPurpose,
        salt: impl Into<Vec<u8>>,
        iterations: Option<i32>,
        hash: Option<HashingAlgorithm>,
    ) -> Result<DeriveKeyRequest, Error> {
        let salt = salt.into();
        if salt.len() < LEAST_SALT {
            return Err(invalid(
                Tag::Salt,
                format!(
                    "the salt of a password has 16 bytes or more, at random, and not {}",
                    salt.len()
                ),
            ));
        }
        let iterations = iterations.unwrap_or(PBKDF2_ITERATIONS);
        if iterations < LEAST_ITERATIONS {
            return Err(invalid(
                Tag::IterationCount,
                format!("PBKDF2 is made with 1000 iterations or more, and not {iterations}"),
            ));
        }
        let parameters = DerivationParameters {
            cryptographic_parameters: hmac_of(hash)?,
            salt: Some(salt),
            iteration_count: Some(iterations),
            ..DerivationParameters::default()
        };
        let method = DerivationMethod::Pbkdf2;
        derived(password.into(), length, purpose, method, parameters)
    }
}
