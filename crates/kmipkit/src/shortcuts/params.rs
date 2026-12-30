//! Level-1 cryptographic parameter presets (Roadmap section 1.1: 20 groups)
//! and FIPS 205 SLH-DSA selector (section 1.6.2).

use crate::protocol::Error;
use crate::protocol::attributes::CryptographicParameters;
use crate::protocol::contract;
use crate::spec::{
    BlockCipherMode, CryptographicAlgorithm, DigitalSignatureAlgorithm, HashingAlgorithm,
    KemAlgorithm, MaskGenerator, PaddingMethod, Tag,
};

/// Hash family for FIPS 205 SLH-DSA parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhDsaFamily {
    /// SHA-2 based SLH-DSA family.
    Sha2,
    /// SHAKE based SLH-DSA family.
    Shake,
}

/// Speed vs. signature-size trade-off for FIPS 205 SLH-DSA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhDsaSpeed {
    /// Fast signing (`f` variant).
    Fast,
    /// Small signature (`s` variant).
    Small,
}

/// Pure vs. pre-hash mode for FIPS 205 SLH-DSA in KMIP 3.0 CSD02.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhDsaMode {
    /// Pure SLH-DSA.
    Pure,
    /// Pre-hash `HashSLH-DSA`.
    PreHash,
}

/// Selector resolving all 24 FIPS 205 SLH-DSA parameter sets (12 pure + 12
/// pre-hash) defined in KMIP 3.0 CSD02.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlhDsaSelector {
    /// Underlying hash family (`SHA2` or `SHAKE`).
    pub family: SlhDsaFamily,
    /// NIST security category: 1 (128), 3 (192), or 5 (256).
    pub category: u8,
    /// Fast (`f`) or Small (`s`).
    pub speed: SlhDsaSpeed,
    /// Pure or PreHash.
    pub mode: SlhDsaMode,
}

impl SlhDsaSelector {
    /// Constructs a new SLH-DSA selector.
    pub const fn new(
        family: SlhDsaFamily,
        category: u8,
        speed: SlhDsaSpeed,
        mode: SlhDsaMode,
    ) -> Self {
        Self {
            family,
            category,
            speed,
            mode,
        }
    }

    /// Resolves this selector to the corresponding KMIP 3.0
    /// [`CryptographicAlgorithm`], or rejects unsupported NIST categories.
    pub fn algorithm(&self) -> Result<CryptographicAlgorithm, Error> {
        use CryptographicAlgorithm as A;
        use SlhDsaFamily::*;
        use SlhDsaMode::*;
        use SlhDsaSpeed::*;
        match (self.family, self.category, self.speed, self.mode) {
            (Sha2, 1, Small, Pure) => Ok(A::SlhDsaSha2_128s),
            (Sha2, 1, Fast, Pure) => Ok(A::SlhDsaSha2_128f),
            (Sha2, 3, Small, Pure) => Ok(A::SlhDsaSha2_192s),
            (Sha2, 3, Fast, Pure) => Ok(A::SlhDsaSha2_192f),
            (Sha2, 5, Small, Pure) => Ok(A::SlhDsaSha2_256s),
            (Sha2, 5, Fast, Pure) => Ok(A::SlhDsaSha2_256f),
            (Shake, 1, Small, Pure) => Ok(A::SlhDsaShake128s),
            (Shake, 1, Fast, Pure) => Ok(A::SlhDsaShake128f),
            (Shake, 3, Small, Pure) => Ok(A::SlhDsaShake192s),
            (Shake, 3, Fast, Pure) => Ok(A::SlhDsaShake192f),
            (Shake, 5, Small, Pure) => Ok(A::SlhDsaShake256s),
            (Shake, 5, Fast, Pure) => Ok(A::SlhDsaShake256f),
            (Sha2, 1, Small, PreHash) => Ok(A::HashSlhDsaSha2_128sWithSha256),
            (Sha2, 1, Fast, PreHash) => Ok(A::HashSlhDsaSha2_128fWithSha256),
            (Sha2, 3, Small, PreHash) => Ok(A::HashSlhDsaSha2_192sWithSha512),
            (Sha2, 3, Fast, PreHash) => Ok(A::HashSlhDsaSha2_192fWithSha512),
            (Sha2, 5, Small, PreHash) => Ok(A::HashSlhDsaSha2_256sWithSha512),
            (Sha2, 5, Fast, PreHash) => Ok(A::HashSlhDsaSha2_256fWithSha512),
            (Shake, 1, Small, PreHash) => Ok(A::HashSlhDsaShake128sWithShake128),
            (Shake, 1, Fast, PreHash) => Ok(A::HashSlhDsaShake128fWithShake128),
            (Shake, 3, Small, PreHash) => Ok(A::HashSlhDsaShake192sWithShake256),
            (Shake, 3, Fast, PreHash) => Ok(A::HashSlhDsaShake192fWithShake256),
            (Shake, 5, Small, PreHash) => Ok(A::HashSlhDsaShake256sWithShake256),
            (Shake, 5, Fast, PreHash) => Ok(A::HashSlhDsaShake256fWithShake256),
            _ => Err(Error::Invalid {
                tag: Tag::NistSecurityCategory.into(),
                reason: format!(
                    "SLH-DSA supports NIST security categories 1, 3, or 5 (got {})",
                    self.category
                ),
            }),
        }
    }
}

/// ML-DSA security levels (FIPS 204).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaLevel {
    /// ML-DSA-44 (NIST Category 2).
    L44,
    /// ML-DSA-65 (NIST Category 3).
    L65,
    /// ML-DSA-87 (NIST Category 5).
    L87,
}

impl MlDsaLevel {
    /// Pure ML-DSA algorithm enum value.
    pub const fn pure_algorithm(self) -> CryptographicAlgorithm {
        match self {
            Self::L44 => CryptographicAlgorithm::MlDsa44,
            Self::L65 => CryptographicAlgorithm::MlDsa65,
            Self::L87 => CryptographicAlgorithm::MlDsa87,
        }
    }

    /// Pre-hash `Hash-ML-DSA-*-with-SHA512` algorithm enum value.
    pub const fn prehash_algorithm(self) -> CryptographicAlgorithm {
        match self {
            Self::L44 => CryptographicAlgorithm::HashMlDsa44WithSha512,
            Self::L65 => CryptographicAlgorithm::HashMlDsa65WithSha512,
            Self::L87 => CryptographicAlgorithm::HashMlDsa87WithSha512,
        }
    }
}

/// ML-KEM security levels (FIPS 203).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlKemLevel {
    /// ML-KEM-512 (NIST Category 1).
    L512,
    /// ML-KEM-768 (NIST Category 3).
    L768,
    /// ML-KEM-1024 (NIST Category 5).
    L1024,
}

impl MlKemLevel {
    /// KMIP 3.0 `CryptographicAlgorithm` for this ML-KEM level.
    pub const fn algorithm(self) -> CryptographicAlgorithm {
        match self {
            Self::L512 => CryptographicAlgorithm::MlKem512,
            Self::L768 => CryptographicAlgorithm::MlKem768,
            Self::L1024 => CryptographicAlgorithm::MlKem1024,
        }
    }
}

/// Hybrid KEM object algorithms defined in KMIP 3.0 CSD02.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridKemGroup {
    /// `X25519MLKEM768` (`0x0000005C`).
    X25519MlKem768,
    /// `SECP256R1MLKEM768` (`0x0000005D`).
    Secp256r1MlKem768,
}

impl HybridKemGroup {
    /// KMIP 3.0 `CryptographicAlgorithm` for this hybrid KEM object.
    pub const fn algorithm(self) -> CryptographicAlgorithm {
        match self {
            Self::X25519MlKem768 => CryptographicAlgorithm::X25519mlkem768,
            Self::Secp256r1MlKem768 => CryptographicAlgorithm::Secp256r1mlkem768,
        }
    }
}

impl CryptographicParameters {
    /// 1.1.1: AES-GCM for encryption: `iv_length = 96` (bits), `tag_length = 16`
    /// (bytes), `random_iv = true`.
    pub fn aes_gcm() -> Self {
        Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Gcm)
            .iv_length(96)
            .tag_length(16)
            .random_iv(true)
    }

    /// 1.1.2: AES-GCM for decryption: same IV/tag lengths, does NOT request a new IV.
    pub fn aes_gcm_for_decrypt() -> Self {
        Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Gcm)
            .iv_length(96)
            .tag_length(16)
    }

    /// 1.1.3: AES-CCM with validated nonce length (`iv_bits` in 56..=104,
    /// multiple of 8) and tag length (`tag_bytes` in 4..=16, even).
    pub fn aes_ccm(iv_bits: i32, tag_bytes: i32) -> Result<Self, Error> {
        contract::validate_ccm_parameters(iv_bits, tag_bytes)?;
        Ok(Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Ccm)
            .iv_length(iv_bits)
            .tag_length(tag_bytes))
    }

    /// 1.1.4: AES-CBC with PKCS#5 padding for encryption (`random_iv = true`).
    /// Note: CBC alone provides confidentiality without message authentication.
    pub fn aes_cbc_pkcs5() -> Self {
        Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Cbc)
            .padding_method(PaddingMethod::Pkcs5)
            .random_iv(true)
    }

    /// 1.1.4: AES-CBC with PKCS#5 padding for decryption (caller supplies IV).
    pub fn aes_cbc_pkcs5_for_decrypt() -> Self {
        Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Cbc)
            .padding_method(PaddingMethod::Pkcs5)
    }

    /// 1.1.5: AES-CTR with explicit counter length (in bits) and initial counter value.
    pub fn aes_ctr(counter_length: i32, initial_counter_value: i32) -> Result<Self, Error> {
        if !(8..=128).contains(&counter_length) || counter_length % 8 != 0 {
            return Err(Error::Invalid {
                tag: Tag::CounterLength.into(),
                reason: format!(
                    "AES-CTR counter length must be a multiple of 8 in 8..=128 bits (got {counter_length})"
                ),
            });
        }
        Ok(Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Ctr)
            .counter_length(counter_length)
            .initial_counter_value(initial_counter_value))
    }

    /// 1.1.6: AES-XTS mode parameters.
    pub fn aes_xts() -> Self {
        Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Xts)
    }

    /// 1.1.7a: AES Key Wrap (NIST SP 800-38F KW).
    pub fn aes_kw() -> Self {
        Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::NISTKeyWrap)
    }

    /// 1.1.7b: AES Key Wrap with Padding (NIST SP 800-38F KWP).
    pub fn aes_kwp() -> Self {
        Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::AESKeyWrapPadding)
    }

    /// 1.1.8: ChaCha20-Poly1305 AEAD parameters (96-bit nonce, 16-byte tag).
    pub fn chacha20_poly1305(random_iv: bool) -> Self {
        let params = Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::ChaCha20Poly1305)
            .block_cipher_mode(BlockCipherMode::Aead)
            .iv_length(96)
            .tag_length(16);
        if random_iv {
            params.random_iv(true)
        } else {
            params
        }
    }

    /// 1.1.8: ChaCha20-Poly1305 AEAD parameters for decryption.
    pub fn chacha20_poly1305_for_decrypt() -> Self {
        Self::chacha20_poly1305(false)
    }

    /// 1.1.9: FPE FF1 is not defined as a standard OASIS KMIP 2.0/2.1/3.0
    /// `BlockCipherMode` value; disabled by default without a vendor contract.
    pub fn fpe_ff1() -> Result<Self, Error> {
        Err(Error::Invalid {
            tag: Tag::BlockCipherMode.into(),
            reason: "FPE FF1 has no standard OASIS KMIP BlockCipherMode; requires explicit vendor extension policy".into(),
        })
    }

    /// 1.1.9: FPE FF3-1 is not defined as a standard OASIS KMIP 2.0/2.1/3.0
    /// `BlockCipherMode` value; disabled by default without a vendor contract.
    pub fn fpe_ff3_1() -> Result<Self, Error> {
        Err(Error::Invalid {
            tag: Tag::BlockCipherMode.into(),
            reason: "FPE FF3-1 has no standard OASIS KMIP BlockCipherMode; requires explicit vendor extension policy".into(),
        })
    }

    /// 1.1.10: RSA-OAEP with explicit `hash` for both OAEP hash and MGF1 hash
    /// (avoiding the OASIS default of SHA-1 for MGF1 when omitted).
    pub fn rsa_oaep(hash: HashingAlgorithm) -> Self {
        Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .padding_method(PaddingMethod::Oaep)
            .hashing_algorithm(hash)
            .mask_generator(MaskGenerator::Mgf1)
            .mask_generator_hashing_algorithm(hash)
    }

    /// 1.1.10: RSA-OAEP with separate OAEP hash, MGF1 hash, and optional `PSource`.
    pub fn rsa_oaep_with(
        hash: HashingAlgorithm,
        mgf1_hash: HashingAlgorithm,
        p_source: Option<Vec<u8>>,
    ) -> Self {
        let mut p = Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .padding_method(PaddingMethod::Oaep)
            .hashing_algorithm(hash)
            .mask_generator(MaskGenerator::Mgf1)
            .mask_generator_hashing_algorithm(mgf1_hash);
        if let Some(ps) = p_source {
            p = p.p_source(ps);
        }
        p
    }

    /// 1.1.11: RSA-PSS with explicit hash, MGF1 hash, and salt length (bytes).
    pub fn rsa_pss(hash: HashingAlgorithm, salt_length: i32) -> Result<Self, Error> {
        if salt_length < 0 {
            return Err(Error::Invalid {
                tag: Tag::SaltLength.into(),
                reason: format!("RSA-PSS salt length must be non-negative (got {salt_length})"),
            });
        }
        Ok(Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .padding_method(PaddingMethod::Pss)
            .hashing_algorithm(hash)
            .mask_generator(MaskGenerator::Mgf1)
            .mask_generator_hashing_algorithm(hash)
            .salt_length(salt_length)
            .digital_signature_algorithm(DigitalSignatureAlgorithm::RsassaPss))
    }

    /// 1.1.12: RSA PKCS#1 v1.5 for signing/verification only.
    pub fn rsa_pkcs1_v15(hash: HashingAlgorithm) -> Result<Self, Error> {
        let dsa = match hash {
            HashingAlgorithm::Sha224 => DigitalSignatureAlgorithm::Sha224WithRsaEncryption,
            HashingAlgorithm::Sha256 => DigitalSignatureAlgorithm::Sha256WithRsaEncryption,
            HashingAlgorithm::Sha384 => DigitalSignatureAlgorithm::Sha384WithRsaEncryption,
            HashingAlgorithm::Sha512 => DigitalSignatureAlgorithm::Sha512WithRsaEncryption,
            HashingAlgorithm::Sha3_256 => DigitalSignatureAlgorithm::Sha3_256WithRsaEncryption,
            HashingAlgorithm::Sha3_384 => DigitalSignatureAlgorithm::Sha3_384WithRsaEncryption,
            HashingAlgorithm::Sha3_512 => DigitalSignatureAlgorithm::Sha3_512WithRsaEncryption,
            _ => {
                return Err(Error::Invalid {
                    tag: Tag::HashingAlgorithm.into(),
                    reason: format!(
                        "unsupported or legacy hashing algorithm {:?} for RSA PKCS#1 v1.5 preset",
                        hash
                    ),
                });
            }
        };
        Ok(Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .padding_method(PaddingMethod::Pkcs1V1_5)
            .hashing_algorithm(hash)
            .digital_signature_algorithm(dsa))
    }

    /// 1.1.13: ECDSA with coherent `DigitalSignatureAlgorithm` and `HashingAlgorithm`.
    pub fn ecdsa(hash: HashingAlgorithm) -> Result<Self, Error> {
        let dsa = match hash {
            HashingAlgorithm::Sha224 => DigitalSignatureAlgorithm::EcdsaWithSha224,
            HashingAlgorithm::Sha256 => DigitalSignatureAlgorithm::EcdsaWithSha256,
            HashingAlgorithm::Sha384 => DigitalSignatureAlgorithm::EcdsaWithSha384,
            HashingAlgorithm::Sha512 => DigitalSignatureAlgorithm::EcdsaWithSha512,
            _ => {
                return Err(Error::Invalid {
                    tag: Tag::HashingAlgorithm.into(),
                    reason: format!(
                        "unsupported or legacy hashing algorithm {:?} for ECDSA preset",
                        hash
                    ),
                });
            }
        };
        Ok(Self::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Ecdsa)
            .hashing_algorithm(hash)
            .digital_signature_algorithm(dsa))
    }

    /// 1.1.14a: Ed25519 signature parameters (no external hash imposed).
    pub fn ed25519() -> Self {
        Self::new().cryptographic_algorithm(CryptographicAlgorithm::Ed25519)
    }

    /// 1.1.14b: Ed448 signature parameters (no external hash imposed).
    pub fn ed448() -> Self {
        Self::new().cryptographic_algorithm(CryptographicAlgorithm::Ed448)
    }

    /// 1.1.15a: HMAC parameters selecting the matching KMIP `CryptographicAlgorithm`.
    pub fn hmac(hash: HashingAlgorithm) -> Result<Self, Error> {
        let alg = hmac_algorithm_for(hash)?;
        Ok(Self::new()
            .cryptographic_algorithm(alg)
            .hashing_algorithm(hash))
    }

    /// 1.1.15b: HMAC-SHA3 parameters for 224, 256, 384, or 512 bits.
    pub fn hmac_sha3(bits: u16) -> Result<Self, Error> {
        let (alg, hash) = match bits {
            224 => (
                CryptographicAlgorithm::HmacSha3_224,
                HashingAlgorithm::Sha3_224,
            ),
            256 => (
                CryptographicAlgorithm::HmacSha3_256,
                HashingAlgorithm::Sha3_256,
            ),
            384 => (
                CryptographicAlgorithm::HmacSha3_384,
                HashingAlgorithm::Sha3_384,
            ),
            512 => (
                CryptographicAlgorithm::HmacSha3_512,
                HashingAlgorithm::Sha3_512,
            ),
            _ => {
                return Err(Error::Invalid {
                    tag: Tag::CryptographicAlgorithm.into(),
                    reason: format!("HMAC-SHA3 supports 224, 256, 384, or 512 bits (got {bits})"),
                });
            }
        };
        Ok(Self::new()
            .cryptographic_algorithm(alg)
            .hashing_algorithm(hash))
    }

    /// 1.1.16: CMAC with an approved block cipher (`Aes` or `TripleDes`).
    pub fn cmac(cipher: CryptographicAlgorithm) -> Result<Self, Error> {
        if !matches!(
            cipher,
            CryptographicAlgorithm::Aes | CryptographicAlgorithm::TripleDes
        ) {
            return Err(Error::Invalid {
                tag: Tag::CryptographicAlgorithm.into(),
                reason: format!("CMAC requires a block cipher (AES or 3DES), got {:?}", cipher),
            });
        }
        Ok(Self::new()
            .cryptographic_algorithm(cipher)
            .block_cipher_mode(BlockCipherMode::Cmac))
    }

    /// 1.1.17: Pure ML-DSA parameters (KMIP 3.0). Context string must be at
    /// most 255 bytes per FIPS 204.
    pub fn ml_dsa(
        level: MlDsaLevel,
        context: Option<Vec<u8>>,
        deterministic: Option<bool>,
    ) -> Result<Self, Error> {
        if let Some(ref ctx) = context
            && ctx.len() > 255
        {
            return Err(Error::Invalid {
                tag: Tag::ContextString.into(),
                reason: format!(
                    "ML-DSA context string exceeds FIPS 204 255-byte limit ({} bytes)",
                    ctx.len()
                ),
            });
        }
        let mut p = Self::new().cryptographic_algorithm(level.pure_algorithm());
        if let Some(ctx) = context {
            p = p.context_string(ctx);
        }
        if let Some(det) = deterministic {
            p = p.deterministic(det);
        }
        Ok(p)
    }

    /// 1.1.18: Pre-hash `Hash-ML-DSA-*-with-SHA512` parameters (KMIP 3.0),
    /// with optional context string and `external_mu` flag.
    pub fn hash_ml_dsa(
        level: MlDsaLevel,
        context: Option<Vec<u8>>,
        external_mu: Option<bool>,
    ) -> Result<Self, Error> {
        if let Some(ref ctx) = context
            && ctx.len() > 255
        {
            return Err(Error::Invalid {
                tag: Tag::ContextString.into(),
                reason: format!(
                    "Hash-ML-DSA context string exceeds FIPS 204 255-byte limit ({} bytes)",
                    ctx.len()
                ),
            });
        }
        let mut p = Self::new()
            .cryptographic_algorithm(level.prehash_algorithm())
            .hashing_algorithm(HashingAlgorithm::Sha512);
        if let Some(ctx) = context {
            p = p.context_string(ctx);
        }
        if let Some(ext) = external_mu {
            p = p.external_mu(ext);
        }
        Ok(p)
    }

    /// 1.1.19: SLH-DSA parameters (KMIP 3.0) resolved via [`SlhDsaSelector`].
    pub fn slh_dsa(
        selector: SlhDsaSelector,
        context: Option<Vec<u8>>,
        deterministic: Option<bool>,
    ) -> Result<Self, Error> {
        if let Some(ref ctx) = context
            && ctx.len() > 255
        {
            return Err(Error::Invalid {
                tag: Tag::ContextString.into(),
                reason: format!(
                    "SLH-DSA context string exceeds FIPS 205 255-byte limit ({} bytes)",
                    ctx.len()
                ),
            });
        }
        let alg = selector.algorithm()?;
        let mut p = Self::new().cryptographic_algorithm(alg);
        if let Some(ctx) = context {
            p = p.context_string(ctx);
        }
        if let Some(det) = deterministic {
            p = p.deterministic(det);
        }
        Ok(p)
    }

    /// 1.1.20a: `KEMAlgorithm::Mlkem` (KMIP 3.0). Parameter set (512/768/1024)
    /// belongs to the key's `CryptographicAlgorithm`.
    pub fn ml_kem() -> Self {
        Self::new().kem_algorithm(KemAlgorithm::Mlkem)
    }

    /// 1.1.20b: `KEMAlgorithm::Dhkem` (KMIP 3.0).
    pub fn dh_kem() -> Self {
        Self::new().kem_algorithm(KemAlgorithm::Dhkem)
    }

    /// 1.1.20c: `KEMAlgorithm::Rsasve` (KMIP 3.0).
    pub fn rsa_sve() -> Self {
        Self::new().kem_algorithm(KemAlgorithm::Rsasve)
    }
}

/// Maps a standard [`HashingAlgorithm`] to its KMIP HMAC [`CryptographicAlgorithm`].
pub fn hmac_algorithm_for(hash: HashingAlgorithm) -> Result<CryptographicAlgorithm, Error> {
    match hash {
        HashingAlgorithm::Sha1 => Ok(CryptographicAlgorithm::HmacSha1),
        HashingAlgorithm::Sha224 => Ok(CryptographicAlgorithm::HmacSha224),
        HashingAlgorithm::Sha256 => Ok(CryptographicAlgorithm::HmacSha256),
        HashingAlgorithm::Sha384 => Ok(CryptographicAlgorithm::HmacSha384),
        HashingAlgorithm::Sha512 => Ok(CryptographicAlgorithm::HmacSha512),
        HashingAlgorithm::Sha3_224 => Ok(CryptographicAlgorithm::HmacSha3_224),
        HashingAlgorithm::Sha3_256 => Ok(CryptographicAlgorithm::HmacSha3_256),
        HashingAlgorithm::Sha3_384 => Ok(CryptographicAlgorithm::HmacSha3_384),
        HashingAlgorithm::Sha3_512 => Ok(CryptographicAlgorithm::HmacSha3_512),
        _ => Err(Error::Invalid {
            tag: Tag::CryptographicAlgorithm.into(),
            reason: format!("no standard KMIP HMAC algorithm for hash {:?}", hash),
        }),
    }
}
