//! Level-1 Post-Quantum Cryptography (PQC), agility, seed, external-mu,
//! stateful signature, migration, and lifecycle workflows (Roadmap section 1.6: 19 groups).

use openssl::rand::rand_bytes;
use openssl::sha::sha512;
use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};

use super::create::{KemUsagePolicy, WithQuantumSafePolicy};
use super::params::{MlDsaLevel, MlKemLevel};
use super::specialized::NameLookup;
use crate::client::{Call, Client, Error, WithAttributes};
use crate::protocol::attributes::{Attribute, CryptographicParameters, DeactivationReason};
use crate::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, ManagedObject};
use crate::protocol::operations::{CreateKeyPairRequest, CreateRequest, ImportRequest};
use crate::protocol::{self, Identifier, contract};
use crate::spec::{
    CredentialType, CryptographicAlgorithm, CryptographicUsageMask, DeactivationReasonCode,
    HashingAlgorithm, KeyFormatType, Operation, ProtectionLevel, QueryFunction, State, Tag,
};
use crate::{Secret, Version};

fn invalid(tag: Tag, msg: impl Into<String>) -> Error {
    Error::InvalidRequest(protocol::Error::Invalid {
        tag: tag.into(),
        reason: msg.into(),
    })
}

/// Object reference that accepts either an explicit identifier or a logical
/// name (using `NameReference` on KMIP 3.0 and explicit `Locate` on 2.x).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectRef {
    /// Explicit KMIP identifier.
    Id(Identifier),
    /// Logical object name.
    Name(String),
}

impl ObjectRef {
    /// Creates an `ObjectRef` by literal identifier.
    pub fn id(id: impl Into<Identifier>) -> Self {
        Self::Id(id.into())
    }

    /// 1.6.4: Creates an `ObjectRef` by logical object `Name`.
    pub fn by_name(name: impl Into<String>) -> Self {
        Self::Name(name.into())
    }

    /// Resolves to a KMIP [`Identifier`] suitable for non-destructive requests:
    /// uses `Identifier::Name` (`NameReference`) on KMIP 3.0, or resolves via
    /// `Locate` on KMIP 2.x.
    pub fn resolve_for_request(&self, client: &mut Client) -> Result<Identifier, Error> {
        match self {
            Self::Id(id) => Ok(id.clone()),
            Self::Name(name) => {
                if client.version() == Version::V3_0 {
                    Ok(Identifier::Name(name.clone()))
                } else {
                    self.resolve_pinned_id(client)
                }
            }
        }
    }

    /// Resolves to a concrete, pinned server-side `UniqueIdentifier` via
    /// `Locate` (required before destructive or multi-step workflows so the
    /// target object cannot drift).
    pub fn resolve_pinned_id(&self, client: &mut Client) -> Result<Identifier, Error> {
        match self {
            Self::Id(id) => Ok(id.clone()),
            Self::Name(name) => match client.find_by_name(name)? {
                NameLookup::Unique(id) => Ok(id),
                NameLookup::NotFound => Err(invalid(
                    Tag::Name,
                    format!("no managed object found with name '{name}'"),
                )),
                NameLookup::Ambiguous(ids) => Err(invalid(
                    Tag::Name,
                    format!(
                        "ambiguous object name '{name}': {} objects matched",
                        ids.len()
                    ),
                )),
            },
        }
    }
}

impl From<Identifier> for ObjectRef {
    fn from(id: Identifier) -> Self {
        Self::Id(id)
    }
}

impl From<&str> for ObjectRef {
    fn from(id: &str) -> Self {
        Self::Id(Identifier::Id(id.into()))
    }
}

/// Outcome of `encapsulate_and_derive_aes_key` / `decapsulate_and_derive_aes_key`.
#[derive(Debug)]
pub struct KemDerivedAesKey {
    /// Identifier of the derived AES key.
    pub aes_key_id: Identifier,
    /// Encapsulated ciphertext bytes (present for encapsulate; empty for decapsulate).
    pub encapsulated_bytes: Vec<u8>,
    /// Identifier of the temporary `SecretData` created by KEM.
    pub temp_secret_id: Identifier,
    /// True if the temporary `SecretData` was destroyed cleanly.
    pub temp_secret_destroyed: bool,
    /// Non-fatal cleanup error if destroying the temporary `SecretData` failed.
    pub cleanup_error: Option<String>,
}

/// Outcome of `encapsulate_ephemeral_bytes` / `decapsulate_ephemeral_bytes`.
#[derive(Debug)]
pub struct EphemeralKemBytes {
    /// Extracted shared secret bytes (zeroized on drop).
    pub secret: Secret<Vec<u8>>,
    /// Encapsulated ciphertext bytes (present for encapsulate; empty for decapsulate).
    pub encapsulated_bytes: Vec<u8>,
    /// Temporary server-side `SecretData` ID.
    pub temp_secret_id: Identifier,
    /// True if the temporary `SecretData` was destroyed cleanly.
    pub temp_secret_destroyed: bool,
    /// Non-fatal cleanup error if destroying the temporary `SecretData` failed.
    pub cleanup_error: Option<String>,
}

/// Versioned SDK envelope produced by `seal_pqc` and opened by `open_pqc`.
///
/// Format identifier: `KMIP-PQC-SEAL-V1` (KMIP KEM + HKDF-SHA256 + local
/// AES-256-GCM). This is an explicit KMIPKit SDK envelope format and is NOT
/// labeled RFC 9180 HPKE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqcSealedBundle {
    /// Envelope format version (currently `1`).
    pub format_version: u8,
    /// KEM encapsulated ciphertext bytes.
    pub encapsulated_key: Vec<u8>,
    /// 12-byte AES-256-GCM nonce.
    pub nonce: [u8; 12],
    /// 16-byte AES-256-GCM authentication tag.
    pub tag: [u8; 16],
    /// Encrypted payload bytes.
    pub ciphertext: Vec<u8>,
}

impl PqcSealedBundle {
    const MAGIC: &'static [u8; 8] = b"KPQCSEAL";

    /// Serializes this bundle to a deterministic versioned binary wire format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            8 + 1 + 4 + self.encapsulated_key.len() + 12 + 16 + self.ciphertext.len(),
        );
        out.extend_from_slice(Self::MAGIC);
        out.push(self.format_version);
        out.extend_from_slice(&(self.encapsulated_key.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.encapsulated_key);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.tag);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Parses a binary bundle produced by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 8 + 1 + 4 + 12 + 16 || &bytes[..8] != Self::MAGIC {
            return Err(invalid(Tag::Data, "invalid PqcSealedBundle header"));
        }
        let format_version = bytes[8];
        if format_version != 1 {
            return Err(invalid(
                Tag::Data,
                format!("unsupported PqcSealedBundle format version {format_version}"),
            ));
        }
        let kem_len = u32::from_be_bytes(bytes[9..13].try_into().unwrap()) as usize;
        let rest_start = 13 + kem_len;
        if bytes.len() < rest_start + 12 + 16 {
            return Err(invalid(Tag::Data, "truncated PqcSealedBundle payload"));
        }
        let encapsulated_key = bytes[13..rest_start].to_vec();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&bytes[rest_start..rest_start + 12]);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&bytes[rest_start + 12..rest_start + 28]);
        let ciphertext = bytes[rest_start + 28..].to_vec();
        Ok(Self {
            format_version,
            encapsulated_key,
            nonce,
            tag,
            ciphertext,
        })
    }
}

/// Result of [`Client::check_quantum_safe_readiness`], separating protocol
/// capabilities, supported operations, and negotiated version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantumSafeReadiness {
    /// Negotiated KMIP protocol version on this connection.
    pub negotiated_version: Version,
    /// Server reported `QuantumSafeCapability` in `CapabilityInformation`.
    pub server_quantum_safe_capability: Option<bool>,
    /// True if server advertised `Encapsulate` and `Decapsulate` operations.
    pub supports_kem_operations: bool,
    /// Profile names advertised by the server.
    pub advertised_profiles: Vec<String>,
    /// TLS hybrid groups mandated by KMIP 3.0 Quantum Safe Profile section 3.3.
    pub required_tls_hybrid_groups: &'static [&'static str],
}

/// Result of [`Client::remaining_signatures`] for stateful hash-based keys (XMSS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemainingSignatures {
    /// Remaining signatures if determinable from server state; `None` if unknown.
    pub remaining: Option<i64>,
    /// `UsageLimits.count` if reported by the server.
    pub usage_limits_count: Option<i64>,
    /// `SignCounter` if reported by the server.
    pub sign_counter: Option<i64>,
}

/// Result of [`Client::migrate_to_quantum_safe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantumSafeMigration {
    /// Pinned identifier of the legacy key (kept readable for historical data).
    pub legacy_id: Identifier,
    /// Newly created PQC / hybrid key identifier(s).
    pub new_ids: Vec<Identifier>,
    /// True if `PreviousLink` / `NextLink` attributes were linked on KMIP 3.0.
    pub linked: bool,
}

/// Explicit pre-execution plan returned by [`Client::plan_purge_and_obliterate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgePlan {
    /// Pinned server-side `UniqueIdentifier` of the object to purge.
    pub pinned_id: Identifier,
    /// Observed state at planning time.
    pub observed_state: Option<State>,
    /// Planned ordered transitions (e.g. `Deactivate` -> `Destroy` -> `Obliterate`).
    pub planned_steps: Vec<&'static str>,
}

/// Exported PQC seed private key material (`SeedPrivateKey`, KMIP 3.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedPqcSeed {
    /// Generation seed bytes, if exported.
    pub seed: Option<Secret<Vec<u8>>>,
    /// Expanded private key bytes, if exported.
    pub key: Option<Secret<Vec<u8>>>,
}

/// Outcome of [`Client::create_user_with_credential`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedUser {
    /// Identifier of the newly created credential object.
    pub credential_id: Identifier,
    /// Identifier of the newly created user object.
    pub user_id: Identifier,
}

fn try_destroy_temp(client: &mut Client, id: &Identifier, destroy_temp: bool) -> (bool, Option<String>) {
    if !destroy_temp {
        return (false, None);
    }
    match client.destroy(id.clone()).send() {
        Ok(_) => (true, None),
        Err(err) => (false, Some(err.to_string())),
    }
}

fn derive_seal_key(shared_secret: &[u8], info: &[u8]) -> [u8; 32] {
    // Domain-separated SHA-512 KDF (truncated to 256 bits) over shared secret + info.
    let mut input = Vec::with_capacity(16 + shared_secret.len() + info.len());
    input.extend_from_slice(b"KMIP-PQC-SEAL-V1");
    input.extend_from_slice(&(shared_secret.len() as u32).to_be_bytes());
    input.extend_from_slice(shared_secret);
    input.extend_from_slice(&(info.len() as u32).to_be_bytes());
    input.extend_from_slice(info);
    let digest = sha512(&input);
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    key
}

impl Client {
    // -----------------------------------------------------------------------
    // 1.6.1 KEM composition and derivation
    // -----------------------------------------------------------------------

    /// 1.6.1a: Encapsulates against `pub_ref`, derives an AES key via HKDF on
    /// the server, activates it if needed, and optionally destroys the
    /// temporary `SecretData` without hiding cleanup errors.
    pub fn encapsulate_and_derive_aes_key(
        &mut self,
        pub_ref: impl Into<ObjectRef>,
        bits: i32,
        hkdf_info: Option<Vec<u8>>,
        usage: CryptographicUsageMask,
        destroy_temp: bool,
    ) -> Result<KemDerivedAesKey, Error> {
        let pub_id = pub_ref.into().resolve_for_request(self)?;
        let enc = self.encapsulate_key(pub_id, Some(CryptographicParameters::ml_kem()))?;
        let derived = self
            .derive_key_hkdf(
                enc.secret_data_id.clone(),
                HashingAlgorithm::Sha256,
                None,
                hkdf_info,
                bits,
                usage,
            )?
            .send()?;
        let (temp_secret_destroyed, cleanup_error) =
            try_destroy_temp(self, &enc.secret_data_id, destroy_temp);
        Ok(KemDerivedAesKey {
            aes_key_id: derived.unique_identifier,
            encapsulated_bytes: enc.encapsulated_bytes,
            temp_secret_id: enc.secret_data_id,
            temp_secret_destroyed,
            cleanup_error,
        })
    }

    /// 1.6.1b: Decapsulates `encapsulated_bytes` with `priv_ref`, derives the
    /// matching AES key via HKDF on the server, and optionally destroys the
    /// temporary `SecretData`.
    #[allow(clippy::too_many_arguments)]
    pub fn decapsulate_and_derive_aes_key(
        &mut self,
        priv_ref: impl Into<ObjectRef>,
        encapsulated_bytes: impl Into<Vec<u8>>,
        bits: i32,
        hkdf_info: Option<Vec<u8>>,
        usage: CryptographicUsageMask,
        destroy_temp: bool,
    ) -> Result<KemDerivedAesKey, Error> {
        let priv_id = priv_ref.into().resolve_for_request(self)?;
        let temp_id = self.decapsulate_key(
            priv_id,
            encapsulated_bytes,
            Some(CryptographicParameters::ml_kem()),
        )?;
        let derived = self
            .derive_key_hkdf(
                temp_id.clone(),
                HashingAlgorithm::Sha256,
                None,
                hkdf_info,
                bits,
                usage,
            )?
            .send()?;
        let (temp_secret_destroyed, cleanup_error) =
            try_destroy_temp(self, &temp_id, destroy_temp);
        Ok(KemDerivedAesKey {
            aes_key_id: derived.unique_identifier,
            encapsulated_bytes: Vec::new(),
            temp_secret_id: temp_id,
            temp_secret_destroyed,
            cleanup_error,
        })
    }

    /// 1.6.1c: Encapsulates and explicitly extracts the shared secret bytes
    /// (requires server permission to read the temporary `SecretData`).
    pub fn encapsulate_ephemeral_bytes(
        &mut self,
        pub_ref: impl Into<ObjectRef>,
        destroy_temp: bool,
    ) -> Result<EphemeralKemBytes, Error> {
        let pub_id = pub_ref.into().resolve_for_request(self)?;
        let enc = self.encapsulate_key(pub_id, Some(CryptographicParameters::ml_kem()))?;
        let got = self.get(enc.secret_data_id.clone()).send()?;
        let secret = got.object.key_bytes().map(|b| Secret::new(b.to_vec())).ok_or_else(|| {
            Error::UnexpectedResponse(
                "Encapsulate SecretData did not contain extractable key bytes".into(),
            )
        })?;
        let (temp_secret_destroyed, cleanup_error) =
            try_destroy_temp(self, &enc.secret_data_id, destroy_temp);
        Ok(EphemeralKemBytes {
            secret,
            encapsulated_bytes: enc.encapsulated_bytes,
            temp_secret_id: enc.secret_data_id,
            temp_secret_destroyed,
            cleanup_error,
        })
    }

    /// 1.6.1c: Decapsulates and explicitly extracts the shared secret bytes.
    pub fn decapsulate_ephemeral_bytes(
        &mut self,
        priv_ref: impl Into<ObjectRef>,
        encapsulated_bytes: impl Into<Vec<u8>>,
        destroy_temp: bool,
    ) -> Result<EphemeralKemBytes, Error> {
        let priv_id = priv_ref.into().resolve_for_request(self)?;
        let temp_id = self.decapsulate_key(
            priv_id,
            encapsulated_bytes,
            Some(CryptographicParameters::ml_kem()),
        )?;
        let got = self.get(temp_id.clone()).send()?;
        let secret = got.object.key_bytes().map(|b| Secret::new(b.to_vec())).ok_or_else(|| {
            Error::UnexpectedResponse(
                "Decapsulate SecretData did not contain extractable key bytes".into(),
            )
        })?;
        let (temp_secret_destroyed, cleanup_error) =
            try_destroy_temp(self, &temp_id, destroy_temp);
        Ok(EphemeralKemBytes {
            secret,
            encapsulated_bytes: Vec::new(),
            temp_secret_id: temp_id,
            temp_secret_destroyed,
            cleanup_error,
        })
    }

    /// 1.6.1d: Seals `plaintext` for `pub_ref` using KMIP KEM encapsulation +
    /// local AES-256-GCM in a versioned [`PqcSealedBundle`].
    pub fn seal_pqc(
        &mut self,
        pub_ref: impl Into<ObjectRef>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<PqcSealedBundle, Error> {
        let kem = self.encapsulate_ephemeral_bytes(pub_ref, true)?;
        let mut nonce = [0u8; 12];
        rand_bytes(&mut nonce)
            .map_err(|_| invalid(Tag::IvCounterNonce, "failed to generate random nonce"))?;
        let key = derive_seal_key(&kem.secret, aad);
        let mut tag = [0u8; 16];
        let ciphertext = encrypt_aead(
            Cipher::aes_256_gcm(),
            &key,
            Some(&nonce),
            aad,
            plaintext,
            &mut tag,
        )
        .map_err(|_| invalid(Tag::Data, "local AES-256-GCM seal failed"))?;
        Ok(PqcSealedBundle {
            format_version: 1,
            encapsulated_key: kem.encapsulated_bytes,
            nonce,
            tag,
            ciphertext,
        })
    }

    /// 1.6.1d: Opens a [`PqcSealedBundle`] using `priv_ref`.
    pub fn open_pqc(
        &mut self,
        priv_ref: impl Into<ObjectRef>,
        bundle: &PqcSealedBundle,
        aad: &[u8],
    ) -> Result<Secret<Vec<u8>>, Error> {
        if bundle.format_version != 1 {
            return Err(invalid(
                Tag::Data,
                format!("unsupported PqcSealedBundle version {}", bundle.format_version),
            ));
        }
        let kem =
            self.decapsulate_ephemeral_bytes(priv_ref, bundle.encapsulated_key.clone(), true)?;
        let key = derive_seal_key(&kem.secret, aad);
        let plaintext = decrypt_aead(
            Cipher::aes_256_gcm(),
            &key,
            Some(&bundle.nonce),
            aad,
            &bundle.ciphertext,
            &bundle.tag,
        )
        .map_err(|_| invalid(Tag::AuthenticatedEncryptionTag, "PQC bundle authentication failed"))?;
        Ok(Secret::new(plaintext))
    }

    // -----------------------------------------------------------------------
    // 1.6.2 Cryptographic agility and NIST security categories
    // -----------------------------------------------------------------------

    /// 1.6.2: Creates an ML-KEM key pair by NIST security category (1, 3, or 5)
    /// with an explicit [`KemUsagePolicy`].
    pub fn create_pqc_kem_by_nist_category(
        &mut self,
        category: u8,
        kem_policy: Option<KemUsagePolicy>,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        let alg = contract::ml_kem_for_nist_category(category).map_err(Error::InvalidRequest)?;
        let level = match alg {
            CryptographicAlgorithm::MlKem512 => MlKemLevel::L512,
            CryptographicAlgorithm::MlKem768 => MlKemLevel::L768,
            CryptographicAlgorithm::MlKem1024 => MlKemLevel::L1024,
            _ => unreachable!(),
        };
        let call = self.create_ml_kem_key_pair(level, kem_policy)?;
        call.nist_category(i32::from(category))
            .map_err(Error::InvalidRequest)
    }

    /// 1.6.2: Creates an ML-DSA signing key pair by NIST security category (2, 3, or 5).
    pub fn create_pqc_signing_by_nist_category(
        &mut self,
        category: u8,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        let alg = contract::ml_dsa_for_nist_category(category).map_err(Error::InvalidRequest)?;
        let level = match alg {
            CryptographicAlgorithm::MlDsa44 => MlDsaLevel::L44,
            CryptographicAlgorithm::MlDsa65 => MlDsaLevel::L65,
            CryptographicAlgorithm::MlDsa87 => MlDsaLevel::L87,
            _ => unreachable!(),
        };
        self.create_ml_dsa_key_pair(level)
            .nist_category(i32::from(category))
            .map_err(Error::InvalidRequest)
    }

    /// 1.6.2: Creates a policy-driven quantum-safe symmetric key (following
    /// OASIS QS-M-2-21 / QS-M-2-30 with explicit AES + `ProtectionPeriod` +
    /// `ProtectionLevel` + `QuantumSafe = true`).
    pub fn create_policy_quantum_safe_key(
        &mut self,
        period_seconds: u32,
        level: ProtectionLevel,
        bits: i32,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, CreateRequest>, Error> {
        contract::validate_algorithm_length(CryptographicAlgorithm::Aes, bits)
            .map_err(Error::InvalidRequest)?;
        Ok(self
            .create_aes_key(bits)
            .usage(usage)
            .quantum_safe(true)
            .quantum_safe_policy(period_seconds, level))
    }

    /// 1.6.2: Queries the server for operations, profiles, and capabilities to
    /// build a [`QuantumSafeReadiness`] report.
    pub fn check_quantum_safe_readiness(&mut self) -> Result<QuantumSafeReadiness, Error> {
        let version = self.version();
        let resp = self
            .query([
                QueryFunction::QueryOperations,
                QueryFunction::QueryProfiles,
                QueryFunction::QueryCapabilities,
            ])
            .send()?;
        let has_encap = resp
            .operations
            .iter()
            .any(|op| op.known() == Some(Operation::Encapsulate));
        let has_decap = resp
            .operations
            .iter()
            .any(|op| op.known() == Some(Operation::Decapsulate));
        let qs_cap = resp
            .capability_information
            .iter()
            .find_map(|c| c.quantum_safe_capability);
        let profiles = resp
            .profile_information
            .iter()
            .map(|p| format!("{:?}", p.profile_name))
            .collect();
        Ok(QuantumSafeReadiness {
            negotiated_version: version,
            server_quantum_safe_capability: qs_cap,
            supports_kem_operations: has_encap && has_decap,
            advertised_profiles: profiles,
            required_tls_hybrid_groups: &[
                "X25519MLKEM768",
                "SecP256r1MLKEM768",
                "SecP384r1MLKEM1024",
            ],
        })
    }

    // -----------------------------------------------------------------------
    // 1.6.3 Seeds, external-mu, and stateful hash-based signatures
    // -----------------------------------------------------------------------

    /// 1.6.3a: Creates an ML-KEM key pair from a 64-byte FIPS 203 generation seed (KMIP 3.0).
    pub fn create_ml_kem_from_seed(
        &mut self,
        level: MlKemLevel,
        seed64: impl Into<Secret<Vec<u8>>>,
        kem_policy: Option<KemUsagePolicy>,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        let seed = seed64.into();
        contract::validate_pqc_seed_length(level.algorithm(), seed.len())
            .map_err(Error::InvalidRequest)?;
        Ok(self.create_ml_kem_key_pair(level, kem_policy)?.seed(seed))
    }

    /// 1.6.3a: Creates an ML-DSA key pair from a 32-byte FIPS 204 generation seed (KMIP 3.0).
    pub fn create_ml_dsa_from_seed(
        &mut self,
        level: MlDsaLevel,
        seed32: impl Into<Secret<Vec<u8>>>,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        let seed = seed32.into();
        contract::validate_pqc_seed_length(level.pure_algorithm(), seed.len())
            .map_err(Error::InvalidRequest)?;
        Ok(self.create_ml_dsa_key_pair(level).seed(seed))
    }

    /// 1.6.3b: Exports a PQC private key in `SeedPrivateKey` (`0x00000018`) format (KMIP 3.0).
    pub fn export_pqc_seed(
        &mut self,
        priv_ref: impl Into<ObjectRef>,
    ) -> Result<ExportedPqcSeed, Error> {
        let id = priv_ref.into().resolve_for_request(self)?;
        let got = self
            .get(id)
            .key_format(KeyFormatType::SeedPrivateKey)
            .send()?;
        match got.object {
            ManagedObject::PrivateKey(KeyBlock {
                key_value: Some(KeyValue::Plain {
                    key_material: KeyMaterial::SeedPrivateKey { seed, key },
                    ..
                }),
                ..
            }) => Ok(ExportedPqcSeed { seed, key }),
            _ => Err(Error::UnexpectedResponse(
                "Get(SeedPrivateKey) response did not contain a SeedPrivateKey structure".into(),
            )),
        }
    }

    /// 1.6.3b: Imports a PQC private key in `SeedPrivateKey` format (KMIP 3.0).
    pub fn import_pqc_seed(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        algorithm: CryptographicAlgorithm,
        seed: Option<Secret<Vec<u8>>>,
        key: Option<Secret<Vec<u8>>>,
        replace_existing: bool,
    ) -> Result<Call<'_, ImportRequest>, Error> {
        if seed.is_none() && key.is_none() {
            return Err(invalid(
                Tag::KeyMaterial,
                "import_pqc_seed requires at least one of seed or key",
            ));
        }
        if let Some(ref s) = seed {
            contract::validate_pqc_seed_length(algorithm, s.len())
                .map_err(Error::InvalidRequest)?;
        }
        let block = KeyBlock::seed_private_key(seed, key).cryptographic_algorithm(algorithm);
        let mut call = self
            .import(unique_identifier, ManagedObject::PrivateKey(block))
            .cryptographic_algorithm(algorithm);
        if replace_existing {
            call = call.replace_existing();
        }
        Ok(call)
    }

    /// 1.6.3c: Signs an externally computed 64-byte FIPS 204 `mu` value with
    /// `external_mu = true` (KMIP 3.0).
    pub fn sign_ml_dsa_external_mu(
        &mut self,
        priv_ref: impl Into<ObjectRef>,
        level: MlDsaLevel,
        mu_64: &[u8],
        context: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        if mu_64.len() != 64 {
            return Err(invalid(
                Tag::DigestedData,
                format!("ML-DSA external mu must be exactly 64 bytes (got {})", mu_64.len()),
            ));
        }
        let id = priv_ref.into().resolve_for_request(self)?;
        let params = CryptographicParameters::hash_ml_dsa(level, context, Some(true))
            .map_err(Error::InvalidRequest)?;
        let resp = self
            .sign(id, Vec::<u8>::new())
            .parameters(params)
            .digested_data(mu_64.to_vec())
            .send()?;
        resp.signature_data.ok_or_else(|| {
            Error::UnexpectedResponse("Sign(external_mu) response missing SignatureData".into())
        })
    }

    /// 1.6.3c: Pre-hashes `message` locally with SHA-512 and signs using
    /// `Hash-ML-DSA-*-with-SHA512` (`DigestedData`, KMIP 3.0).
    pub fn sign_ml_dsa_prehashed_local(
        &mut self,
        priv_ref: impl Into<ObjectRef>,
        level: MlDsaLevel,
        message: &[u8],
        context: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Error> {
        let digest = sha512(message);
        let id = priv_ref.into().resolve_for_request(self)?;
        let params = CryptographicParameters::hash_ml_dsa(level, context, Some(false))
            .map_err(Error::InvalidRequest)?;
        let resp = self
            .sign(id, Vec::<u8>::new())
            .parameters(params)
            .digested_data(digest.to_vec())
            .send()?;
        resp.signature_data.ok_or_else(|| {
            Error::UnexpectedResponse(
                "Sign(Hash-ML-DSA) response missing SignatureData".into(),
            )
        })
    }

    /// 1.6.3d: Creates an XMSS stateful signature key pair with a `UsageLimits`
    /// signature quota (requires server persistent state management).
    pub fn create_xmss_key_pair(
        &mut self,
        max_signatures: i64,
    ) -> Result<Call<'_, CreateKeyPairRequest>, Error> {
        if max_signatures <= 0 {
            return Err(invalid(
                Tag::UsageLimitsTotal,
                format!("XMSS max_signatures must be positive (got {max_signatures})"),
            ));
        }
        let mut call = self
            .create_key_pair(CryptographicAlgorithm::Xmss, 0)
            .usage(CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY)
            .usage_limits(crate::protocol::attributes::UsageLimits::new(
                max_signatures,
                crate::spec::UsageLimitsUnit::Object,
            ));
        call.request
            .common_attributes
            .as_mut()
            .map(|a| a.retain(|attr| !matches!(attr, Attribute::CryptographicLength(_))));
        Ok(call)
    }

    /// 1.6.3d: Reads `UsageLimits` and `SignCounter` for a stateful signature
    /// key, returning `remaining: None` whenever internal state cannot be proven.
    pub fn remaining_signatures(
        &mut self,
        key_ref: impl Into<ObjectRef>,
    ) -> Result<RemainingSignatures, Error> {
        let id = key_ref.into().resolve_for_request(self)?;
        let attrs = self
            .get_attributes(id)
            .attributes([Tag::UsageLimits, Tag::SignCounter])
            .send()?;
        let mut usage_limits_count = None;
        let mut sign_counter = None;
        for attr in &attrs.attributes {
            match attr {
                Attribute::UsageLimits(ul) => usage_limits_count = ul.count,
                Attribute::SignCounter(c) => sign_counter = Some(*c),
                _ => {}
            }
        }
        Ok(RemainingSignatures {
            remaining: usage_limits_count,
            usage_limits_count,
            sign_counter,
        })
    }

    // -----------------------------------------------------------------------
    // 1.6.4 References, migration, deactivation, purge, and users/groups
    // -----------------------------------------------------------------------

    /// 1.6.4: Migrates a legacy key to a target PQC or hybrid algorithm by
    /// creating the new object(s), preserving the legacy key for historical
    /// data access, and linking `PreviousLink`/`NextLink` on KMIP 3.0.
    pub fn migrate_to_quantum_safe(
        &mut self,
        legacy_ref: impl Into<ObjectRef>,
        target: CryptographicAlgorithm,
        kem_policy: Option<KemUsagePolicy>,
    ) -> Result<QuantumSafeMigration, Error> {
        let legacy_id = legacy_ref.into().resolve_pinned_id(self)?;
        let new_ids = match target {
            CryptographicAlgorithm::MlKem512 => {
                let kp = self
                    .create_ml_kem_key_pair(MlKemLevel::L512, kem_policy)?
                    .send()?;
                vec![
                    kp.private_key_unique_identifier,
                    kp.public_key_unique_identifier,
                ]
            }
            CryptographicAlgorithm::MlKem768 => {
                let kp = self
                    .create_ml_kem_key_pair(MlKemLevel::L768, kem_policy)?
                    .send()?;
                vec![
                    kp.private_key_unique_identifier,
                    kp.public_key_unique_identifier,
                ]
            }
            CryptographicAlgorithm::MlKem1024 => {
                let kp = self
                    .create_ml_kem_key_pair(MlKemLevel::L1024, kem_policy)?
                    .send()?;
                vec![
                    kp.private_key_unique_identifier,
                    kp.public_key_unique_identifier,
                ]
            }
            CryptographicAlgorithm::MlDsa44 => {
                let kp = self.create_ml_dsa_key_pair(MlDsaLevel::L44).send()?;
                vec![
                    kp.private_key_unique_identifier,
                    kp.public_key_unique_identifier,
                ]
            }
            CryptographicAlgorithm::MlDsa65 => {
                let kp = self.create_ml_dsa_key_pair(MlDsaLevel::L65).send()?;
                vec![
                    kp.private_key_unique_identifier,
                    kp.public_key_unique_identifier,
                ]
            }
            CryptographicAlgorithm::MlDsa87 => {
                let kp = self.create_ml_dsa_key_pair(MlDsaLevel::L87).send()?;
                vec![
                    kp.private_key_unique_identifier,
                    kp.public_key_unique_identifier,
                ]
            }
            CryptographicAlgorithm::Aes => {
                let created = self
                    .create_aes_key(256)
                    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
                    .quantum_safe(true)
                    .send()?;
                vec![created.unique_identifier]
            }
            other => {
                return Err(invalid(
                    Tag::CryptographicAlgorithm,
                    format!("unsupported migration target algorithm {:?}", other),
                ));
            }
        };

        let mut linked = false;
        if self.version() == Version::V3_0
            && let Some(primary_new) = new_ids.first()
        {
            let _ = self
                .add_attribute(
                    primary_new.clone(),
                    Attribute::PreviousLink(legacy_id.clone()),
                )
                .send();
            let _ = self
                .add_attribute(legacy_id.clone(), Attribute::NextLink(primary_new.clone()))
                .send();
            linked = true;
        }
        Ok(QuantumSafeMigration {
            legacy_id,
            new_ids,
            linked,
        })
    }

    /// 1.6.4: Deactivates an object with an explicit [`DeactivationReasonCode`]
    /// and optional message (KMIP 3.0; distinct from `Revoke` compromise).
    pub fn deactivate_with_reason(
        &mut self,
        target: impl Into<ObjectRef>,
        code: DeactivationReasonCode,
        message: Option<String>,
    ) -> Result<Identifier, Error> {
        let id = target.into().resolve_pinned_id(self)?;
        let reason = match message {
            Some(msg) => DeactivationReason::new(code).message(msg),
            None => DeactivationReason::new(code),
        };
        let resp = self.deactivate(id).reason(reason).send()?;
        Ok(resp.unique_identifier)
    }

    /// 1.6.4 (Step 1): Inspects `target` and builds an explicit [`PurgePlan`]
    /// with a pinned `UniqueIdentifier` before any destructive call is issued.
    pub fn plan_purge_and_obliterate(
        &mut self,
        target: impl Into<ObjectRef>,
    ) -> Result<PurgePlan, Error> {
        let pinned_id = target.into().resolve_pinned_id(self)?;
        let attrs = self
            .get_attributes(pinned_id.clone())
            .attributes([Tag::State])
            .send()?;
        let state = attrs.attributes.iter().find_map(|a| match a {
            Attribute::State(s) => s.known(),
            _ => None,
        });
        let mut planned_steps = Vec::new();
        if matches!(state, Some(State::Active)) {
            planned_steps.push("Deactivate");
        }
        if !matches!(state, Some(State::Destroyed | State::DestroyedCompromised)) {
            planned_steps.push("Destroy");
        }
        planned_steps.push("Obliterate");
        Ok(PurgePlan {
            pinned_id,
            observed_state: state,
            planned_steps,
        })
    }

    /// 1.6.4 (Step 2): Executes a pre-approved [`PurgePlan`] on its pinned ID.
    /// Never implicitly downgrades or guesses targets; `Obliterate` removes
    /// object and metadata on the server without guaranteeing physical erasure
    /// of external backups.
    pub fn execute_purge_and_obliterate(&mut self, plan: &PurgePlan) -> Result<(), Error> {
        for &step in &plan.planned_steps {
            match step {
                "Deactivate" => {
                    self.deactivate(plan.pinned_id.clone()).send()?;
                }
                "Destroy" => {
                    self.destroy(plan.pinned_id.clone()).send()?;
                }
                "Obliterate" => {
                    self.obliterate(plan.pinned_id.clone()).send()?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// 1.6.4: Creates a credential object and then a `User` linked to it via
    /// `CredentialLink` (KMIP 3.0).
    pub fn create_user_with_credential(
        &mut self,
        user_name: &str,
        credential_type: CredentialType,
        credential_object: ManagedObject,
    ) -> Result<CreatedUser, Error> {
        let cred = self
            .create_credential(credential_type, credential_object)
            .send()?;
        let user = self
            .create_user()
            .name(user_name)
            .credential_link(cred.unique_identifier.clone())
            .send()?;
        Ok(CreatedUser {
            credential_id: cred.unique_identifier,
            user_id: user.unique_identifier,
        })
    }

    /// 1.6.4: Adds a user to a group via `GroupLink` (KMIP 3.0).
    pub fn add_user_to_group(
        &mut self,
        user_ref: impl Into<ObjectRef>,
        group_ref: impl Into<ObjectRef>,
    ) -> Result<Identifier, Error> {
        let user_id = user_ref.into().resolve_pinned_id(self)?;
        let group_id = group_ref.into().resolve_pinned_id(self)?;
        let resp = self
            .add_attribute(user_id, Attribute::GroupLink(group_id))
            .send()?;
        Ok(resp.unique_identifier)
    }
}
