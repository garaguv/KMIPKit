//! Level-1 key creation and activation workflows (Roadmap section 1.2: 12 groups).
//!
//! Enforces OASIS minimum-privilege rules:
//! - Never silently substitutes a usage mask for ML-KEM / Hybrid KEM keys
//!   (OASIS KMIP 3.0 CSD02 has no `ENCAPSULATE`/`DECAPSULATE` usage bits).
//! - Activation inspects the object's `State` first: activates only when
//!   `Pre-Active` without a conflicting future `ActivationDate`, returns
//!   already-active keys without double-activating, and preserves all created
//!   identifiers on partial failure.

use std::time::{SystemTime, UNIX_EPOCH};

use super::params::{HybridKemGroup, MlDsaLevel, MlKemLevel, SlhDsaSelector, hmac_algorithm_for};
use crate::client::{Call, Client, Error, WithAttributes};
use crate::protocol::attributes::{Attribute, CryptographicDomainParameters};
use crate::protocol::operations::{CreateKeyPairRequest, CreateRequest};
use crate::protocol::{self, Identifier, contract};
use crate::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, Mask, ObjectType,
    ProtectionLevel, RecommendedCurve, State, Tag,
};

/// Intended cryptographic purpose of an asymmetric key pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose {
    /// Private key signs (`SIGN`), public key verifies (`VERIFY`).
    SignVerify,
    /// Private key decrypts (`DECRYPT`), public key encrypts (`ENCRYPT`).
    EncryptDecrypt,
    /// Key agreement (`KEY_AGREEMENT`).
    KeyAgreement,
    /// Private key unwraps (`UNWRAP_KEY`), public key wraps (`WRAP_KEY`).
    WrapUnwrap,
}

impl KeyPurpose {
    /// Returns `(private_usage, public_usage)` for this purpose.
    pub const fn masks(self) -> (CryptographicUsageMask, CryptographicUsageMask) {
        match self {
            Self::SignVerify => (
                CryptographicUsageMask::SIGN,
                CryptographicUsageMask::VERIFY,
            ),
            Self::EncryptDecrypt => (
                CryptographicUsageMask::DECRYPT,
                CryptographicUsageMask::ENCRYPT,
            ),
            Self::KeyAgreement => (
                CryptographicUsageMask::KEY_AGREEMENT,
                CryptographicUsageMask::KEY_AGREEMENT,
            ),
            Self::WrapUnwrap => (
                CryptographicUsageMask::UNWRAP_KEY,
                CryptographicUsageMask::WRAP_KEY,
            ),
        }
    }
}

/// Explicit KEM usage mask policy required by KMIP 3.0 CSD02 (where no
/// dedicated `ENCAPSULATE` / `DECAPSULATE` usage mask bits exist).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KemUsagePolicy {
    /// Usage mask for the KEM private key (used with *Decapsulate*).
    pub private_usage: CryptographicUsageMask,
    /// Usage mask for the KEM public key (used with *Encapsulate*).
    pub public_usage: CryptographicUsageMask,
}

impl KemUsagePolicy {
    /// Constructs an explicit KEM usage policy. Both masks must be non-empty.
    pub fn new(
        private_usage: CryptographicUsageMask,
        public_usage: CryptographicUsageMask,
    ) -> Result<Self, protocol::Error> {
        contract::require_kem_usage_policy(Some(private_usage))?;
        contract::require_kem_usage_policy(Some(public_usage))?;
        Ok(Self {
            private_usage,
            public_usage,
        })
    }
}

/// Outcome of creating and activating a single managed object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivatedKey {
    /// Identifier of the created object.
    pub unique_identifier: Identifier,
    /// Observed state after creation / activation.
    pub state: Option<State>,
    /// True if `Activate` was sent; false if the server created it already `Active`.
    pub activated_now: bool,
}

/// Outcome of creating and activating an asymmetric key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivatedKeyPair {
    /// Identifier of the private key.
    pub private_key_id: Identifier,
    /// Identifier of the public key.
    pub public_key_id: Identifier,
    /// Observed private key state.
    pub private_state: Option<State>,
    /// Observed public key state.
    pub public_state: Option<State>,
    /// True if `Activate` was sent for the private key.
    pub private_activated_now: bool,
    /// True if `Activate` was sent for the public key.
    pub public_activated_now: bool,
}

/// Error returned when creation succeeded (objects exist on the server) but
/// activation failed or conflicted with a future `ActivationDate`.
#[derive(Debug)]
pub struct PartialActivationError {
    /// Identifier(s) already created on the server so the caller can reconcile.
    pub created_ids: Vec<Identifier>,
    /// Underlying KMIP or policy error.
    pub source: Error,
}

impl std::fmt::Display for PartialActivationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "activation failed after creating {} object(s): {}",
            self.created_ids.len(),
            self.source
        )
    }
}

impl std::error::Error for PartialActivationError {}

fn activate_if_needed(client: &mut Client, id: &Identifier) -> Result<(Option<State>, bool), Error> {
    let attrs = client
        .get_attributes(id.clone())
        .attributes([Tag::State, Tag::ActivationDate])
        .send()?;
    let mut state: Option<State> = None;
    let mut activation_date: Option<i64> = None;
    for attr in &attrs.attributes {
        match attr {
            Attribute::State(s) => state = s.known(),
            Attribute::ActivationDate(ts) => activation_date = Some(*ts),
            _ => {}
        }
    }
    match state {
        Some(State::Active) => Ok((Some(State::Active), false)),
        Some(State::PreActive) | None => {
            if let Some(ts) = activation_date {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                if ts > now {
                    return Err(Error::InvalidRequest(protocol::Error::Invalid {
                        tag: Tag::ActivationDate.into(),
                        reason: format!(
                            "object has a future ActivationDate ({ts}); refusing to override scheduled activation"
                        ),
                    }));
                }
            }
            client.activate(id.clone()).send()?;
            Ok((Some(State::Active), true))
        }
        Some(other) => Err(Error::InvalidRequest(protocol::Error::Invalid {
            tag: Tag::State.into(),
            reason: format!(
                "cannot activate object in state {:?}; only Pre-Active objects can be activated",
                other
            ),
        })),
    }
}

impl Call<'_, CreateRequest> {
    /// 1.2.1: Sends *Create* and activates the object only if it is `Pre-Active`
    /// without a conflicting future `ActivationDate`. Preserves the created ID
    /// inside [`PartialActivationError`] if activation fails.
    pub fn send_active(self) -> Result<ActivatedKey, PartialActivationError> {
        let client = self.client;
        let created = client
            .send_one(&self.request, &self.options)
            .map_err(|source| PartialActivationError {
                created_ids: Vec::new(),
                source,
            })?;
        let id = created.unique_identifier;
        match activate_if_needed(client, &id) {
            Ok((state, activated_now)) => Ok(ActivatedKey {
                unique_identifier: id,
                state,
                activated_now,
            }),
            Err(source) => Err(PartialActivationError {
                created_ids: vec![id],
                source,
            }),
        }
    }
}

impl Call<'_, CreateKeyPairRequest> {
    /// 1.2.1: Sends *Create Key Pair* and activates each member that is
    /// `Pre-Active` without double-activating already-active keys. Preserves
    /// both created IDs inside [`PartialActivationError`] on partial failure.
    pub fn send_active(self) -> Result<ActivatedKeyPair, PartialActivationError> {
        let client = self.client;
        let created = client
            .send_one(&self.request, &self.options)
            .map_err(|source| PartialActivationError {
                created_ids: Vec::new(),
                source,
            })?;
        let priv_id = created.private_key_unique_identifier;
        let pub_id = created.public_key_unique_identifier;
        let (private_state, private_activated_now) =
            activate_if_needed(client, &priv_id).map_err(|source| PartialActivationError {
                created_ids: vec![priv_id.clone(), pub_id.clone()],
                source,
            })?;
        let (public_state, public_activated_now) =
            activate_if_needed(client, &pub_id).map_err(|source| PartialActivationError {
                created_ids: vec![priv_id.clone(), pub_id.clone()],
                source,
            })?;
        Ok(ActivatedKeyPair {
            private_key_id: priv_id,
            public_key_id: pub_id,
            private_state,
            public_state,
            private_activated_now,
            public_activated_now,
        })
    }
}

/// 1.6.2: Quantum-safe policy & NIST security category helpers on any
/// [`WithAttributes`] creation call.
pub trait WithQuantumSafePolicy: WithAttributes {
    /// Sets `ProtectionPeriod` (interval in seconds) and `ProtectionLevel`
    /// (`High` or `Low`), valid in KMIP 2.0, 2.1, and 3.0.
    fn quantum_safe_policy(self, period_seconds: u32, level: ProtectionLevel) -> Self {
        self.protection_period(period_seconds)
            .protection_level(level)
    }

    /// Sets `NISTSecurityCategory` (1..=5, KMIP 3.0 creation-time only).
    fn nist_category(self, category: i32) -> Result<Self, protocol::Error> {
        if !(1..=5).contains(&category) {
            return Err(protocol::Error::Invalid {
                tag: Tag::NistSecurityCategory.into(),
                reason: format!("NIST security category must be in 1..=5 (got {category})"),
            });
        }
        Ok(self.nist_security_category(category))
    }
}

impl<T: WithAttributes> WithQuantumSafePolicy for T {}

/// Returns the standard bit length of a well-known NIST / SEC / Brainpool curve.
pub fn curve_bit_length(curve: RecommendedCurve) -> Option<i32> {
    match curve {
        RecommendedCurve::P192 | RecommendedCurve::Secp192k1 => Some(192),
        RecommendedCurve::P224 | RecommendedCurve::Secp224k1 => Some(224),
        RecommendedCurve::P256
        | RecommendedCurve::Secp256k1
        | RecommendedCurve::Brainpoolp256r1 => Some(256),
        RecommendedCurve::P384 | RecommendedCurve::Brainpoolp384r1 => Some(384),
        RecommendedCurve::P521 => Some(521),
        RecommendedCurve::Brainpoolp512r1 => Some(512),
        RecommendedCurve::Curve25519 => Some(255),
        RecommendedCurve::Curve448 => Some(448),
        _ => None,
    }
}

impl Client {
    /// 1.2.2: Creates an AES key with bidirectional `ENCRYPT | DECRYPT` usage
    /// preset (caller can narrow permissions via `.usage(...)`).
    pub fn create_aes_encrypt_key(&mut self, bits: i32) -> Result<Call<'_, CreateRequest>, Error> {
        contract::validate_algorithm_length(CryptographicAlgorithm::Aes, bits)
            .map_err(Error::InvalidRequest)?;
        Ok(self
            .create_aes_key(bits)
            .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT))
    }

    /// 1.2.3: Creates an AES Key-Encryption Key (KEK) with `WRAP_KEY` and/or
    /// `UNWRAP_KEY` usage and explicit `extractable` policy.
    pub fn create_wrapping_aes_key(
        &mut self,
        bits: i32,
        usage: CryptographicUsageMask,
        extractable: bool,
    ) -> Result<Call<'_, CreateRequest>, Error> {
        contract::validate_algorithm_length(CryptographicAlgorithm::Aes, bits)
            .map_err(Error::InvalidRequest)?;
        let allowed = CryptographicUsageMask::WRAP_KEY | CryptographicUsageMask::UNWRAP_KEY;
        if usage.is_empty() || (usage.bits() & !allowed.bits()) != 0 {
            return Err(Error::InvalidRequest(protocol::Error::Invalid {
                tag: Tag::CryptographicUsageMask.into(),
                reason: "wrapping AES key usage must contain only WRAP_KEY and/or UNWRAP_KEY"
                    .into(),
            }));
        }
        Ok(self
            .create_aes_key(bits)
            .usage(usage)
            .extractable(extractable))
    }

    /// 1.2.4: Creates an HMAC key for `hash`, `bits`, and explicit MAC usage
    /// (`MAC_GENERATE` and/or `MAC_VERIFY`).
    pub fn create_hmac_key(
        &mut self,
        hash: HashingAlgorithm,
        bits: i32,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, CreateRequest>, Error> {
        let alg = hmac_algorithm_for(hash).map_err(Error::InvalidRequest)?;
        if bits <= 0 || bits % 8 != 0 {
            return Err(Error::InvalidRequest(protocol::Error::Invalid {
                tag: Tag::CryptographicLength.into(),
                reason: format!("HMAC key length must be a positive multiple of 8 (got {bits})"),
            }));
        }
        let allowed =
            CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY;
        if usage.is_empty() || (usage.bits() & !allowed.bits()) != 0 {
            return Err(Error::InvalidRequest(protocol::Error::Invalid {
                tag: Tag::CryptographicUsageMask.into(),
                reason: "HMAC key usage must contain only MAC_GENERATE and/or MAC_VERIFY".into(),
            }));
        }
        Ok(self
            .create(ObjectType::SymmetricKey)
            .cryptographic_algorithm(alg)
            .cryptographic_length(bits)
            .cryptographic_usage_mask(usage))
    }

    /// 1.2.5: Creates an RSA key pair with explicit [`KeyPurpose`] and
    /// minimum-privilege private/public usage masks.
    pub fn create_rsa_key_pair(
        &mut self,
        bits: i32,
        purpose: KeyPurpose,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        contract::validate_algorithm_length(CryptographicAlgorithm::Rsa, bits)
            .map_err(Error::InvalidRequest)?;
        let (priv_mask, pub_mask) = purpose.masks();
        Ok(self
            .create_key_pair(CryptographicAlgorithm::Rsa, bits)
            .usage(priv_mask, pub_mask))
    }

    /// 1.2.6: Creates an EC key pair on `curve` with explicit [`KeyPurpose`].
    pub fn create_ec_key_pair(
        &mut self,
        curve: RecommendedCurve,
        purpose: KeyPurpose,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        let alg = match purpose {
            KeyPurpose::SignVerify => CryptographicAlgorithm::Ecdsa,
            KeyPurpose::KeyAgreement => CryptographicAlgorithm::Ecdh,
            _ => CryptographicAlgorithm::Ec,
        };
        let (priv_mask, pub_mask) = purpose.masks();
        let bits = curve_bit_length(curve).unwrap_or(0);
        let domain = CryptographicDomainParameters::curve(curve);
        let mut call = self.create_key_pair(alg, bits).usage(priv_mask, pub_mask);
        if bits == 0 {
            call.request
                .common_attributes
                .as_mut()
                .map(|a| a.retain(|attr| !matches!(attr, Attribute::CryptographicLength(_))));
        }
        Ok(call.cryptographic_domain_parameters(domain))
    }

    /// 1.2.7a: Creates an Ed25519 key pair (`SIGN` on private, `VERIFY` on public).
    pub fn create_ed25519_key_pair(&mut self) -> Call<'_, CreateKeyPairRequest> {
        let mut call = self
            .create_key_pair(CryptographicAlgorithm::Ed25519, 0)
            .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY);
        call.request
            .common_attributes
            .as_mut()
            .map(|a| a.retain(|attr| !matches!(attr, Attribute::CryptographicLength(_))));
        call
    }

    /// 1.2.7b: Creates an Ed448 key pair (`SIGN` on private, `VERIFY` on public).
    pub fn create_ed448_key_pair(&mut self) -> Call<'_, CreateKeyPairRequest> {
        let mut call = self
            .create_key_pair(CryptographicAlgorithm::Ed448, 0)
            .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY);
        call.request
            .common_attributes
            .as_mut()
            .map(|a| a.retain(|attr| !matches!(attr, Attribute::CryptographicLength(_))));
        call
    }

    /// 1.2.8a: Creates an X25519 key pair (KMIP 3.0) with explicit usage mask
    /// (does not silently assume `KEY_AGREEMENT` authorizes `DERIVE_KEY`).
    pub fn create_x25519_key_pair(
        &mut self,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        if usage.is_empty() {
            return Err(Error::InvalidRequest(protocol::Error::Invalid {
                tag: Tag::CryptographicUsageMask.into(),
                reason: "X25519 key pair requires an explicit CryptographicUsageMask".into(),
            }));
        }
        let mut call = self
            .create_key_pair(CryptographicAlgorithm::X25519, 0)
            .usage(usage, usage);
        call.request
            .common_attributes
            .as_mut()
            .map(|a| a.retain(|attr| !matches!(attr, Attribute::CryptographicLength(_))));
        Ok(call)
    }

    /// 1.2.8b: Creates an X448 key pair (KMIP 3.0) with explicit usage mask.
    pub fn create_x448_key_pair(
        &mut self,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        if usage.is_empty() {
            return Err(Error::InvalidRequest(protocol::Error::Invalid {
                tag: Tag::CryptographicUsageMask.into(),
                reason: "X448 key pair requires an explicit CryptographicUsageMask".into(),
            }));
        }
        let mut call = self
            .create_key_pair(CryptographicAlgorithm::X448, 0)
            .usage(usage, usage);
        call.request
            .common_attributes
            .as_mut()
            .map(|a| a.retain(|attr| !matches!(attr, Attribute::CryptographicLength(_))));
        Ok(call)
    }

    /// 1.2.9: Creates an ML-DSA key pair (KMIP 3.0) with `SIGN` / `VERIFY`.
    pub fn create_ml_dsa_key_pair(&mut self, level: MlDsaLevel) -> Call<'_, CreateKeyPairRequest> {
        let mut call = self
            .create_key_pair(level.pure_algorithm(), 0)
            .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY);
        call.request
            .common_attributes
            .as_mut()
            .map(|a| a.retain(|attr| !matches!(attr, Attribute::CryptographicLength(_))));
        call
    }

    /// 1.2.10: Creates an SLH-DSA key pair (KMIP 3.0) resolved from [`SlhDsaSelector`].
    pub fn create_slh_dsa_key_pair(
        &mut self,
        selector: SlhDsaSelector,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        let alg = selector.algorithm().map_err(Error::InvalidRequest)?;
        let mut call = self
            .create_key_pair(alg, 0)
            .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY);
        call.request
            .common_attributes
            .as_mut()
            .map(|a| a.retain(|attr| !matches!(attr, Attribute::CryptographicLength(_))));
        Ok(call)
    }

    /// 1.2.11: Creates an ML-KEM key pair (KMIP 3.0). Requires an explicit
    /// [`KemUsagePolicy`] because KMIP 3.0 CSD02 defines no dedicated
    /// `ENCAPSULATE`/`DECAPSULATE` usage mask bits.
    pub fn create_ml_kem_key_pair(
        &mut self,
        level: MlKemLevel,
        kem_policy: Option<KemUsagePolicy>,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        let policy = kem_policy.ok_or_else(|| {
            Error::InvalidRequest(
                contract::require_kem_usage_policy(None).unwrap_err(),
            )
        })?;
        let mut call = self
            .create_key_pair(level.algorithm(), 0)
            .usage(policy.private_usage, policy.public_usage);
        call.request
            .common_attributes
            .as_mut()
            .map(|a| a.retain(|attr| !matches!(attr, Attribute::CryptographicLength(_))));
        Ok(call)
    }

    /// 1.2.12: Creates a hybrid KEM key pair (`X25519MLKEM768` or
    /// `SECP256R1MLKEM768`, KMIP 3.0 CSD02) with an explicit [`KemUsagePolicy`].
    pub fn create_hybrid_kem_key_pair(
        &mut self,
        group: HybridKemGroup,
        kem_policy: Option<KemUsagePolicy>,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        let policy = kem_policy.ok_or_else(|| {
            Error::InvalidRequest(
                contract::require_kem_usage_policy(None).unwrap_err(),
            )
        })?;
        let mut call = self
            .create_key_pair(group.algorithm(), 0)
            .usage(policy.private_usage, policy.public_usage);
        call.request
            .common_attributes
            .as_mut()
            .map(|a| a.retain(|attr| !matches!(attr, Attribute::CryptographicLength(_))));
        Ok(call)
    }
}
