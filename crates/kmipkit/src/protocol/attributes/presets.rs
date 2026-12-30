//! *Cryptographic Parameters* that are right as they come, and the
//! post-quantum algorithms by their security category.
//!
//! A preset says every field that KMIP asks of its algorithm, and those whose
//! default in KMIP is not what a program expects (SHA-1 in the mask of OAEP
//! and PSS). Any field can still be changed after it.

use super::CryptographicParameters;
use crate::protocol::Error;
use crate::spec::{
    BlockCipherMode, CryptographicAlgorithm, DigitalSignatureAlgorithm, Enumeration as _,
    HashingAlgorithm, MaskGenerator, PaddingMethod, Tag,
};

/// The bits of an AES block, which is the whole counter block of CTR.
const AES_BLOCK: i32 = 128;
/// The longest context of FIPS 204 and FIPS 205, in bytes.
const MAX_CONTEXT: usize = 255;

fn invalid(tag: Tag, reason: impl Into<String>) -> Error {
    Error::Invalid {
        tag: tag.into(),
        reason: reason.into(),
    }
}

fn no_preset(tag: Tag, what: &str, name: &str) -> Error {
    invalid(
        tag,
        format!("there are no parameters made for {what} with {name}: set the fields one by one"),
    )
}

/// Refuses a hash that OAEP and PSS are not made with.
fn of_rsa(hash: HashingAlgorithm, field: Tag) -> Result<(), Error> {
    use HashingAlgorithm as H;
    match hash {
        H::Sha1
        | H::Sha224
        | H::Sha256
        | H::Sha384
        | H::Sha512
        | H::Sha512_224
        | H::Sha512_256
        | H::Sha3_224
        | H::Sha3_256
        | H::Sha3_384
        | H::Sha3_512 => Ok(()),
        other => Err(no_preset(field, "OAEP and PSS", other.name())),
    }
}

/// The parameters ready to use of the algorithms used most.
impl CryptographicParameters {
    /// AES in a mode of operation.
    fn aes(mode: BlockCipherMode) -> CryptographicParameters {
        CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(mode)
    }

    /// *Random IV*, only if the server is to make it.
    fn server_makes_iv(self, random_iv: bool) -> CryptographicParameters {
        if random_iv {
            self.random_iv(true)
        } else {
            self
        }
    }

    /// AES-GCM with an IV of 96 bits and a tag of 16 bytes.
    ///
    /// `random_iv` asks the server to make the IV, which it returns with the
    /// data: `true` to encrypt, `false` to decrypt or if the program gives the
    /// IV, which must never be the same twice with a key.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::attributes::CryptographicParameters;
    ///
    /// let sealed = client
    ///     .encrypt("key-1", b"hello")
    ///     .parameters(CryptographicParameters::aes_gcm(true))
    ///     .send()?;
    /// # let _ = sealed;
    /// # Ok(())
    /// # }
    /// ```
    pub fn aes_gcm(random_iv: bool) -> CryptographicParameters {
        Self::aes(BlockCipherMode::Gcm)
            .iv_length(96)
            .tag_length(16)
            .server_makes_iv(random_iv)
    }

    /// AES-CCM (NIST SP 800-38C) for data of `data_length` bytes, with a nonce
    /// of `iv_length` bits (56 to 104, in whole bytes) and a tag of
    /// `tag_length` bytes (4 to 16, even). `random_iv` as in
    /// [`aes_gcm`](Self::aes_gcm).
    ///
    /// Fails if a length is another, or if the data are too long for the
    /// nonce: with one of 104 bits CCM takes less than 64 KiB, and with one of
    /// 96 bits, less than 16 MiB.
    pub fn aes_ccm(
        data_length: u64,
        iv_length: i32,
        tag_length: i32,
        random_iv: bool,
    ) -> Result<CryptographicParameters, Error> {
        if !(56..=104).contains(&iv_length) || iv_length % 8 != 0 {
            return Err(invalid(
                Tag::IvLength,
                format!(
                    "CCM takes a nonce of 56 to 104 bits, in whole bytes, and not of {iv_length}"
                ),
            ));
        }
        if !(4..=16).contains(&tag_length) || tag_length % 2 != 0 {
            return Err(invalid(
                Tag::TagLength,
                format!(
                    "CCM takes a tag of 4, 6, 8, 10, 12, 14 or 16 bytes, and not of {tag_length}"
                ),
            ));
        }
        // What the nonce leaves of the block, but one byte, has the length of
        // the data.
        let for_length = (AES_BLOCK - 8 - iv_length) as u32;
        if for_length < u64::BITS && data_length >> for_length != 0 {
            return Err(invalid(
                Tag::IvLength,
                format!(
                    "CCM does not take {data_length} bytes with a nonce of {iv_length} bits: a shorter one is needed"
                ),
            ));
        }
        Ok(Self::aes(BlockCipherMode::Ccm)
            .iv_length(iv_length)
            .tag_length(tag_length)
            .server_makes_iv(random_iv))
    }

    /// AES-CBC with the padding of PKCS#5. `random_iv` as in
    /// [`aes_gcm`](Self::aes_gcm).
    ///
    /// CBC does not notice data that somebody changed: for new data, use
    /// [`aes_gcm`](Self::aes_gcm).
    pub fn aes_cbc_pkcs5(random_iv: bool) -> CryptographicParameters {
        Self::aes(BlockCipherMode::Cbc)
            .padding_method(PaddingMethod::Pkcs5)
            .server_makes_iv(random_iv)
    }

    /// AES-CTR with a counter block of 128 bits (the *IV Length*, which KMIP
    /// requires for this mode), whose last `counter_length` bits are the
    /// counter. `initial_counter_value` is where it starts, if the IV does not
    /// say it: 1, with a counter of 32 bits, is RFC 3686. `random_iv` as in
    /// [`aes_gcm`](Self::aes_gcm).
    ///
    /// CTR does not notice data that somebody changed, and a counter block used
    /// twice with a key gives the data away.
    ///
    /// Fails if the counter is not of 1 to 128 bits, or cannot start there; and
    /// if the server is to make the IV and a counter of 128 bits that starts at
    /// a given value leaves it nothing to choose, for every message would then
    /// have the same one.
    pub fn aes_ctr(
        counter_length: i32,
        initial_counter_value: Option<i32>,
        random_iv: bool,
    ) -> Result<CryptographicParameters, Error> {
        if !(1..=AES_BLOCK).contains(&counter_length) {
            return Err(invalid(
                Tag::CounterLength,
                format!("the counter of CTR has 1 to 128 bits, and not {counter_length}"),
            ));
        }
        if let Some(value) = initial_counter_value
            && (value < 0 || (counter_length < 31 && value >> counter_length != 0))
        {
            return Err(invalid(
                Tag::InitialCounterValue,
                format!("a counter of {counter_length} bits cannot start at {value}"),
            ));
        }
        if random_iv && counter_length == AES_BLOCK && initial_counter_value.is_some() {
            return Err(invalid(
                Tag::InitialCounterValue,
                "a counter of 128 bits is the whole IV: if it starts at a given value, the server has none to make",
            ));
        }
        let mut parameters = Self::aes(BlockCipherMode::Ctr)
            .iv_length(AES_BLOCK)
            .counter_length(counter_length)
            .server_makes_iv(random_iv);
        parameters.initial_counter_value = initial_counter_value;
        Ok(parameters)
    }

    /// AES Key Wrap: that of RFC 3394 (*NISTKeyWrap*), or with `with_padding`
    /// that of RFC 5649 (*AESKeyWrapPadding*), which takes a key of any number
    /// of bytes. For the *Key Information* of a key that wraps another.
    pub fn aes_key_wrap(with_padding: bool) -> CryptographicParameters {
        Self::aes(if with_padding {
            BlockCipherMode::AESKeyWrapPadding
        } else {
            BlockCipherMode::NISTKeyWrap
        })
    }

    /// ChaCha20-Poly1305 (RFC 8439) with a nonce of 96 bits and a tag of 16
    /// bytes. `random_iv` asks the server to make the nonce: only of a server that
    /// never repeats one, since 96 bits at random are too few for many messages
    /// with a key (RFC 8439 2.6). If that is not known, the program gives one of
    /// its own each time, a counter for example.
    pub fn chacha20_poly1305(random_iv: bool) -> CryptographicParameters {
        CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::ChaCha20Poly1305)
            .block_cipher_mode(BlockCipherMode::Aead)
            .iv_length(96)
            .tag_length(16)
            .server_makes_iv(random_iv)
    }

    /// RSA-OAEP with the hash `hashing_algorithm`, and `mask_hashing_algorithm`
    /// in its mask (MGF1). Both are said, since other programs do not agree on
    /// the second: KMIP takes SHA-1 if it is left out. `p_source` is the label,
    /// empty in almost every program, and then left out.
    ///
    /// Fails if a hash is not SHA-1 or one of SHA-2 and SHA-3 (RFC 8017).
    pub fn rsa_oaep(
        hashing_algorithm: HashingAlgorithm,
        mask_hashing_algorithm: HashingAlgorithm,
        p_source: impl Into<Vec<u8>>,
    ) -> Result<CryptographicParameters, Error> {
        of_rsa(hashing_algorithm, Tag::HashingAlgorithm)?;
        of_rsa(mask_hashing_algorithm, Tag::MaskGeneratorHashingAlgorithm)?;
        let label = p_source.into();
        let mut parameters = CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .padding_method(PaddingMethod::Oaep)
            .hashing_algorithm(hashing_algorithm)
            .mask_generator(MaskGenerator::Mgf1)
            .mask_generator_hashing_algorithm(mask_hashing_algorithm);
        parameters.p_source = (!label.is_empty()).then_some(label);
        Ok(parameters)
    }

    /// RSA-PSS with the hash `hashing_algorithm`, the same in its mask (MGF1),
    /// and a salt of `salt_length` bytes: the size of the hash (32 for SHA-256)
    /// is what most programs use.
    ///
    /// Fails if `salt_length` is negative, or if the hash is not SHA-1 or one of
    /// SHA-2 and SHA-3 (RFC 8017).
    pub fn rsa_pss(
        hashing_algorithm: HashingAlgorithm,
        salt_length: i32,
    ) -> Result<CryptographicParameters, Error> {
        of_rsa(hashing_algorithm, Tag::HashingAlgorithm)?;
        if salt_length < 0 {
            return Err(invalid(
                Tag::SaltLength,
                format!("a salt cannot have {salt_length} bytes"),
            ));
        }
        // INTEROP
        // Date:     2026-12-30
        // Server:   Utimaco ESKM 8.54.9
        // Change:   no Digital Signature Algorithm (RSASSA-PSS).
        // Reason:   it refuses it (docs/interop).
        // Standard: KMIP 2.1 4.16: either that one, or the Cryptographic
        //           Algorithm and the Hashing Algorithm, which are sent.
        Ok(CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .padding_method(PaddingMethod::Pss)
            .hashing_algorithm(hashing_algorithm)
            .mask_generator(MaskGenerator::Mgf1)
            .mask_generator_hashing_algorithm(hashing_algorithm)
            .salt_length(salt_length))
    }

    /// RSA with the padding of PKCS#1 v1.5, to sign and to verify, never to
    /// encrypt.
    ///
    /// Fails if the hash is not SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256,
    /// SHA3-384 or SHA3-512.
    pub fn rsa_pkcs1_v15(
        hashing_algorithm: HashingAlgorithm,
    ) -> Result<CryptographicParameters, Error> {
        use DigitalSignatureAlgorithm as D;
        let signature = match hashing_algorithm {
            HashingAlgorithm::Sha224 => D::Sha224WithRsaEncryption,
            HashingAlgorithm::Sha256 => D::Sha256WithRsaEncryption,
            HashingAlgorithm::Sha384 => D::Sha384WithRsaEncryption,
            HashingAlgorithm::Sha512 => D::Sha512WithRsaEncryption,
            HashingAlgorithm::Sha3_256 => D::Sha3_256WithRsaEncryption,
            HashingAlgorithm::Sha3_384 => D::Sha3_384WithRsaEncryption,
            HashingAlgorithm::Sha3_512 => D::Sha3_512WithRsaEncryption,
            other => {
                return Err(no_preset(
                    Tag::HashingAlgorithm,
                    "a signature of RSA",
                    other.name(),
                ));
            }
        };
        let parameters = CryptographicParameters::new().padding_method(PaddingMethod::Pkcs1V1_5);
        Ok(parameters.signature(CryptographicAlgorithm::Rsa, hashing_algorithm, signature))
    }

    /// ECDSA with the hash `hashing_algorithm`.
    ///
    /// Fails if it is not SHA-224, SHA-256, SHA-384 or SHA-512, the ones
    /// this takes.
    pub fn ecdsa(hashing_algorithm: HashingAlgorithm) -> Result<CryptographicParameters, Error> {
        use DigitalSignatureAlgorithm as D;
        let signature = match hashing_algorithm {
            HashingAlgorithm::Sha224 => D::EcdsaWithSha224,
            HashingAlgorithm::Sha256 => D::EcdsaWithSha256,
            HashingAlgorithm::Sha384 => D::EcdsaWithSha384,
            HashingAlgorithm::Sha512 => D::EcdsaWithSha512,
            other => return Err(no_preset(Tag::HashingAlgorithm, "ECDSA", other.name())),
        };
        let parameters = CryptographicParameters::new();
        Ok(parameters.signature(CryptographicAlgorithm::Ecdsa, hashing_algorithm, signature))
    }

    // INTEROP
    // Date:     2026-12-22
    // Server:   Cosmian KMS 5.30.0, PQCToday KMIP 0.17.0
    // Change:   the hash of a signature is said twice: in the Digital Signature
    //           Algorithm and in the Hashing Algorithm.
    // Reason:   the first server reads only the one, and the second only the
    //           other (docs/interop); `signing.rs` does the same.
    // Standard: KMIP 2.1 4.16 has either way, and both say the same.
    fn signature(
        self,
        algorithm: CryptographicAlgorithm,
        hash: HashingAlgorithm,
        signature: DigitalSignatureAlgorithm,
    ) -> CryptographicParameters {
        self.cryptographic_algorithm(algorithm)
            .hashing_algorithm(hash)
            .digital_signature_algorithm(signature)
    }

    /// HMAC with the hash `hashing_algorithm`, for *MAC* and *MAC Verify*.
    ///
    /// Fails if it is not SHA-1 or one of SHA-2 and SHA-3 that KMIP has an HMAC
    /// for (224, 256, 384 and 512 bits).
    pub fn hmac(hashing_algorithm: HashingAlgorithm) -> Result<CryptographicParameters, Error> {
        let algorithm = CryptographicAlgorithm::hmac(hashing_algorithm)?;
        Ok(CryptographicParameters::new().cryptographic_algorithm(algorithm))
    }

    /// CMAC (NIST SP 800-38B) with the block cipher `algorithm`, for *MAC* and
    /// *MAC Verify*.
    ///
    /// Fails if it is not AES or Triple DES.
    pub fn cmac(algorithm: CryptographicAlgorithm) -> Result<CryptographicParameters, Error> {
        use CryptographicAlgorithm as A;
        if !matches!(algorithm, A::Aes | A::TripleDes) {
            return Err(no_preset(
                Tag::CryptographicAlgorithm,
                "CMAC",
                algorithm.name(),
            ));
        }
        Ok(CryptographicParameters::new()
            .cryptographic_algorithm(algorithm)
            .block_cipher_mode(BlockCipherMode::Cmac))
    }

    /// ML-DSA (FIPS 204) of the whole message, with `algorithm` *ML-DSA-44*,
    /// *ML-DSA-65* or *ML-DSA-87* ([`CryptographicAlgorithm::ml_dsa`] gives it
    /// by its category). KMIP 3.0.
    ///
    /// `context` is a text of the program that whoever verifies has to give
    /// too, of 255 bytes at most; empty is none. `deterministic` makes the same
    /// signature each time for the same message; `false` is what FIPS 204
    /// prefers.
    ///
    /// Fails if the algorithm is another, or the context is longer.
    pub fn ml_dsa(
        algorithm: CryptographicAlgorithm,
        context: impl Into<Vec<u8>>,
        deterministic: bool,
    ) -> Result<CryptographicParameters, Error> {
        let known = algorithm.name().starts_with("ML-DSA-");
        Self::post_quantum(known, "ML-DSA", algorithm, context.into(), deterministic)
    }

    /// HashML-DSA (FIPS 204, section 5.4), which signs the hash of the message:
    /// `algorithm` is *Hash-ML-DSA-44-with-SHA512* or that of 65 or 87. The rest
    /// is as in [`ml_dsa`](Self::ml_dsa). A signature of the one is not valid
    /// for the other. KMIP 3.0.
    pub fn hash_ml_dsa(
        algorithm: CryptographicAlgorithm,
        context: impl Into<Vec<u8>>,
        deterministic: bool,
    ) -> Result<CryptographicParameters, Error> {
        let known = algorithm.name().starts_with("Hash-ML-DSA-");
        Self::post_quantum(
            known,
            "HashML-DSA",
            algorithm,
            context.into(),
            deterministic,
        )
    }

    /// SLH-DSA (FIPS 205), of the message or of its hash as `algorithm` says,
    /// one of the 24 of KMIP ([`CryptographicAlgorithm::slh_dsa`] gives it by its
    /// category). The rest is as in [`ml_dsa`](Self::ml_dsa). KMIP 3.0.
    pub fn slh_dsa(
        algorithm: CryptographicAlgorithm,
        context: impl Into<Vec<u8>>,
        deterministic: bool,
    ) -> Result<CryptographicParameters, Error> {
        let name = algorithm.name();
        let known = name.starts_with("SLH-DSA-") || name.starts_with("Hash-SLH-DSA-");
        Self::post_quantum(known, "SLH-DSA", algorithm, context.into(), deterministic)
    }

    fn post_quantum(
        known: bool,
        what: &str,
        algorithm: CryptographicAlgorithm,
        context: Vec<u8>,
        deterministic: bool,
    ) -> Result<CryptographicParameters, Error> {
        if !known {
            return Err(invalid(
                Tag::CryptographicAlgorithm,
                format!("{} is not an algorithm of {what}", algorithm.name()),
            ));
        }
        if context.len() > MAX_CONTEXT {
            return Err(invalid(
                Tag::ContextString,
                format!(
                    "the context has {} bytes, and {what} takes {MAX_CONTEXT} at most",
                    context.len()
                ),
            ));
        }
        let mut parameters = CryptographicParameters::new().cryptographic_algorithm(algorithm);
        parameters.context_string = (!context.is_empty()).then_some(context);
        parameters.deterministic = deterministic.then_some(true);
        Ok(parameters)
    }
}

/// The HMAC of a hash: the algorithm of its keys and of its parameters.
impl CryptographicAlgorithm {
    pub(crate) fn hmac(hash: HashingAlgorithm) -> Result<CryptographicAlgorithm, Error> {
        use CryptographicAlgorithm as A;
        Ok(match hash {
            HashingAlgorithm::Sha1 => A::HmacSha1,
            HashingAlgorithm::Sha224 => A::HmacSha224,
            HashingAlgorithm::Sha256 => A::HmacSha256,
            HashingAlgorithm::Sha384 => A::HmacSha384,
            HashingAlgorithm::Sha512 => A::HmacSha512,
            HashingAlgorithm::Sha3_224 => A::HmacSha3_224,
            HashingAlgorithm::Sha3_256 => A::HmacSha3_256,
            HashingAlgorithm::Sha3_384 => A::HmacSha3_384,
            HashingAlgorithm::Sha3_512 => A::HmacSha3_512,
            other => return Err(no_preset(Tag::HashingAlgorithm, "HMAC", other.name())),
        })
    }
}

fn no_category(what: &str, categories: &str, category: i32) -> Error {
    invalid(
        Tag::NistSecurityCategory,
        format!("{what} has the security categories {categories}, and not {category}"),
    )
}

/// The post-quantum algorithms by the security category of NIST: 1 is as hard
/// to break as AES-128, 3 as AES-192 and 5 as AES-256. KMIP 3.0.
impl CryptographicAlgorithm {
    /// ML-KEM (FIPS 203) of a security category: 1 is *ML-KEM-512*, 3
    /// *ML-KEM-768* and 5 *ML-KEM-1024*. It has no other: they fail.
    pub fn ml_kem(category: i32) -> Result<CryptographicAlgorithm, Error> {
        Ok(match category {
            1 => CryptographicAlgorithm::MlKem512,
            3 => CryptographicAlgorithm::MlKem768,
            5 => CryptographicAlgorithm::MlKem1024,
            _ => return Err(no_category("ML-KEM", "1, 3 and 5", category)),
        })
    }

    /// ML-DSA (FIPS 204) of a security category: 2 is *ML-DSA-44*, 3
    /// *ML-DSA-65* and 5 *ML-DSA-87*. It has no other: they fail. With
    /// `pre_hash`, the one that signs the hash of the message
    /// (*Hash-ML-DSA-65-with-SHA512*).
    pub fn ml_dsa(category: i32, pre_hash: bool) -> Result<CryptographicAlgorithm, Error> {
        use CryptographicAlgorithm as A;
        Ok(match (category, pre_hash) {
            (2, false) => A::MlDsa44,
            (3, false) => A::MlDsa65,
            (5, false) => A::MlDsa87,
            (2, true) => A::HashMlDsa44WithSha512,
            (3, true) => A::HashMlDsa65WithSha512,
            (5, true) => A::HashMlDsa87WithSha512,
            _ => return Err(no_category("ML-DSA", "2, 3 and 5", category)),
        })
    }

    /// SLH-DSA (FIPS 205) of a security category (1, 3 or 5: any other fails),
    /// made of SHA-2 or, with `shake`, of SHAKE. With `fast` it signs sooner
    /// and its signatures are longer (*SLH-DSA-SHA2-128f*, and not *-128s*). With
    /// `pre_hash`, the one that signs the hash of the message.
    ///
    /// ```
    /// use kmipkit::spec::CryptographicAlgorithm;
    ///
    /// let small = CryptographicAlgorithm::slh_dsa(3, true, false, false)?;
    /// assert_eq!(small, CryptographicAlgorithm::SlhDsaShake192s);
    /// # Ok::<(), kmipkit::protocol::Error>(())
    /// ```
    pub fn slh_dsa(
        category: i32,
        shake: bool,
        fast: bool,
        pre_hash: bool,
    ) -> Result<CryptographicAlgorithm, Error> {
        use CryptographicAlgorithm as A;
        // The four of each: small, fast, and the same with the hash.
        let of = match (category, shake) {
            (1, false) => [
                A::SlhDsaSha2_128s,
                A::SlhDsaSha2_128f,
                A::HashSlhDsaSha2_128sWithSha256,
                A::HashSlhDsaSha2_128fWithSha256,
            ],
            (3, false) => [
                A::SlhDsaSha2_192s,
                A::SlhDsaSha2_192f,
                A::HashSlhDsaSha2_192sWithSha512,
                A::HashSlhDsaSha2_192fWithSha512,
            ],
            (5, false) => [
                A::SlhDsaSha2_256s,
                A::SlhDsaSha2_256f,
                A::HashSlhDsaSha2_256sWithSha512,
                A::HashSlhDsaSha2_256fWithSha512,
            ],
            (1, true) => [
                A::SlhDsaShake128s,
                A::SlhDsaShake128f,
                A::HashSlhDsaShake128sWithShake128,
                A::HashSlhDsaShake128fWithShake128,
            ],
            (3, true) => [
                A::SlhDsaShake192s,
                A::SlhDsaShake192f,
                A::HashSlhDsaShake192sWithShake256,
                A::HashSlhDsaShake192fWithShake256,
            ],
            (5, true) => [
                A::SlhDsaShake256s,
                A::SlhDsaShake256f,
                A::HashSlhDsaShake256sWithShake256,
                A::HashSlhDsaShake256fWithShake256,
            ],
            _ => return Err(no_category("SLH-DSA", "1, 3 and 5", category)),
        };
        Ok(of[usize::from(fast) + 2 * usize::from(pre_hash)])
    }
}
