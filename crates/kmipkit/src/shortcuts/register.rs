//! Level-1 object registration and import workflows (Roadmap section 1.3: 13 groups).
//!
//! Uses OpenSSL for strict local DER/PEM validation without leaking key
//! material into error messages. Rejects ambiguous PEM labels and multi-block
//! chains when a single object is expected.

use openssl::ec::EcKey;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509Req};

use crate::Secret;
use crate::client::{Call, Client, Error, WithAttributes};
use crate::protocol::objects::{
    Certificate, CertificateRequest, KeyBlock, KeyWrappingData, ManagedObject, OpaqueObject,
    SecretData,
};
use crate::protocol::operations::{ImportRequest, RegisterRequest};
use crate::protocol::{self, Identifier, contract};
use crate::spec::{
    CertificateRequestType, CertificateType, CryptographicAlgorithm, CryptographicUsageMask,
    KeyFormatType, KeyWrapType, Mask, ObjectType, SecretDataType, Tag,
};

fn invalid(tag: Tag, msg: impl Into<String>) -> Error {
    Error::InvalidRequest(protocol::Error::Invalid {
        tag: tag.into(),
        reason: msg.into(),
    })
}

/// Ensures PEM text contains exactly one block with one of `expected_labels`.
fn ensure_single_pem(pem: &str, expected_labels: &[&str], tag: Tag) -> Result<(), Error> {
    let mut found = Vec::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            found.push(label);
        }
    }
    if found.is_empty() {
        return Err(invalid(tag, "input does not contain a PEM block"));
    }
    if found.len() > 1 {
        return Err(invalid(
            tag,
            format!(
                "expected a single PEM object, found {} blocks (use chain registration explicitly)",
                found.len()
            ),
        ));
    }
    if !expected_labels.contains(&found[0]) {
        return Err(invalid(
            tag,
            format!(
                "unexpected PEM label '{}'; expected one of: {}",
                found[0],
                expected_labels.join(", ")
            ),
        ));
    }
    Ok(())
}

fn pkey_algorithm_and_bits(pkey: &PKey<openssl::pkey::Private>) -> (CryptographicAlgorithm, i32) {
    use openssl::pkey::Id;
    let bits = pkey.bits() as i32;
    let alg = match pkey.id() {
        Id::RSA => CryptographicAlgorithm::Rsa,
        Id::EC => CryptographicAlgorithm::Ecdsa,
        Id::ED25519 => CryptographicAlgorithm::Ed25519,
        Id::ED448 => CryptographicAlgorithm::Ed448,
        Id::X25519 => CryptographicAlgorithm::X25519,
        Id::X448 => CryptographicAlgorithm::X448,
        Id::DSA => CryptographicAlgorithm::Dsa,
        _ => CryptographicAlgorithm::Rsa,
    };
    (alg, bits)
}

fn pubkey_algorithm_and_bits(pkey: &PKey<openssl::pkey::Public>) -> (CryptographicAlgorithm, i32) {
    use openssl::pkey::Id;
    let bits = pkey.bits() as i32;
    let alg = match pkey.id() {
        Id::RSA => CryptographicAlgorithm::Rsa,
        Id::EC => CryptographicAlgorithm::Ecdsa,
        Id::ED25519 => CryptographicAlgorithm::Ed25519,
        Id::ED448 => CryptographicAlgorithm::Ed448,
        Id::X25519 => CryptographicAlgorithm::X25519,
        Id::X448 => CryptographicAlgorithm::X448,
        Id::DSA => CryptographicAlgorithm::Dsa,
        _ => CryptographicAlgorithm::Rsa,
    };
    (alg, bits)
}

impl Client {
    /// 1.3.1: Registers a raw AES key (16, 24, or 32 bytes) with explicit usage.
    pub fn register_raw_aes_key(
        &mut self,
        key_bytes: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let secret = key_bytes.into();
        let bits = (secret.len() * 8) as i32;
        contract::validate_algorithm_length(CryptographicAlgorithm::Aes, bits)
            .map_err(Error::InvalidRequest)?;
        if usage.is_empty() {
            return Err(invalid(
                Tag::CryptographicUsageMask,
                "AES key registration requires a non-empty CryptographicUsageMask",
            ));
        }
        let block = KeyBlock::raw(secret, CryptographicAlgorithm::Aes, bits);
        Ok(self
            .register(ManagedObject::SymmetricKey(block))
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .cryptographic_length(bits)
            .cryptographic_usage_mask(usage))
    }

    /// 1.3.2: Registers a raw symmetric key of any symmetric algorithm.
    pub fn register_raw_symmetric_key(
        &mut self,
        algorithm: CryptographicAlgorithm,
        key_bytes: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let secret = key_bytes.into();
        if secret.is_empty() {
            return Err(invalid(
                Tag::KeyMaterial,
                "symmetric key material must not be empty",
            ));
        }
        let bits = (secret.len() * 8) as i32;
        contract::validate_algorithm_length(algorithm, bits).map_err(Error::InvalidRequest)?;
        if usage.is_empty() {
            return Err(invalid(
                Tag::CryptographicUsageMask,
                "symmetric key registration requires a non-empty CryptographicUsageMask",
            ));
        }
        let block = KeyBlock::raw(secret, algorithm, bits);
        Ok(self
            .register(ManagedObject::SymmetricKey(block))
            .cryptographic_algorithm(algorithm)
            .cryptographic_length(bits)
            .cryptographic_usage_mask(usage))
    }

    /// 1.3.3a: Validates and registers a single X.509 certificate from DER bytes.
    pub fn register_certificate_der(
        &mut self,
        der: impl Into<Vec<u8>>,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let der = der.into();
        let cert = X509::from_der(&der)
            .map_err(|_| invalid(Tag::CertificateValue, "invalid X.509 DER certificate"))?;
        let canonical = cert
            .to_der()
            .map_err(|_| invalid(Tag::CertificateValue, "failed to re-encode X.509 DER"))?;
        let length = canonical.len() as i32;
        let obj = ManagedObject::Certificate(Certificate::new(CertificateType::X509, canonical));
        Ok(self
            .register(obj)
            .certificate_type(CertificateType::X509)
            .certificate_length(length))
    }

    /// 1.3.3b: Validates and registers a single X.509 certificate from PEM text.
    pub fn register_certificate_pem(
        &mut self,
        pem: &str,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        ensure_single_pem(pem, &["CERTIFICATE"], Tag::CertificateValue)?;
        let cert = X509::from_pem(pem.as_bytes())
            .map_err(|_| invalid(Tag::CertificateValue, "invalid X.509 PEM certificate"))?;
        let der = cert
            .to_der()
            .map_err(|_| invalid(Tag::CertificateValue, "failed to convert X.509 PEM to DER"))?;
        self.register_certificate_der(der)
    }

    /// 1.3.4a: Validates and registers a PKCS#10 CSR from DER bytes.
    pub fn register_csr_pkcs10_der(
        &mut self,
        der: impl Into<Vec<u8>>,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let der = der.into();
        let req = X509Req::from_der(&der)
            .map_err(|_| invalid(Tag::CertificateRequestValue, "invalid PKCS#10 DER CSR"))?;
        let canonical = req
            .to_der()
            .map_err(|_| invalid(Tag::CertificateRequestValue, "failed to encode PKCS#10 DER"))?;
        let obj = ManagedObject::CertificateRequest(CertificateRequest::new(
            CertificateRequestType::Pkcs10,
            canonical,
        ));
        Ok(self.register(obj))
    }

    /// 1.3.4b: Validates and registers a PKCS#10 CSR from PEM text.
    pub fn register_csr_pkcs10_pem(
        &mut self,
        pem: &str,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        ensure_single_pem(
            pem,
            &["CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"],
            Tag::CertificateRequestValue,
        )?;
        let req = X509Req::from_pem(pem.as_bytes())
            .map_err(|_| invalid(Tag::CertificateRequestValue, "invalid PKCS#10 PEM CSR"))?;
        let der = req
            .to_der()
            .map_err(|_| invalid(Tag::CertificateRequestValue, "failed to convert CSR PEM to DER"))?;
        self.register_csr_pkcs10_der(der)
    }

    /// 1.3.5a: Validates and registers an unencrypted PKCS#8 private key from DER.
    pub fn register_private_key_pkcs8_der(
        &mut self,
        der: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let der = der.into();
        if usage.is_empty() {
            return Err(invalid(
                Tag::CryptographicUsageMask,
                "private key registration requires a non-empty CryptographicUsageMask",
            ));
        }
        let pkey = PKey::private_key_from_pkcs8(&der)
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid unencrypted PKCS#8 DER private key"))?;
        let (alg, bits) = pkey_algorithm_and_bits(&pkey);
        let block = KeyBlock::pkcs8(der)
            .cryptographic_algorithm(alg)
            .cryptographic_length(bits);
        Ok(self
            .register(ManagedObject::PrivateKey(block))
            .cryptographic_algorithm(alg)
            .cryptographic_length(bits)
            .cryptographic_usage_mask(usage))
    }

    /// 1.3.5b: Validates and registers an unencrypted PKCS#8 private key from PEM.
    pub fn register_private_key_pkcs8_pem(
        &mut self,
        pem: &str,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        ensure_single_pem(pem, &["PRIVATE KEY"], Tag::KeyMaterial)?;
        let pkey = PKey::private_key_from_pem(pem.as_bytes())
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid PKCS#8 PEM private key"))?;
        let der = pkey
            .private_key_to_pkcs8()
            .map_err(|_| invalid(Tag::KeyMaterial, "failed to convert private key PEM to PKCS#8 DER"))?;
        self.register_private_key_pkcs8_der(Secret::new(der), usage)
    }

    /// 1.3.6a: Validates and registers an RSA PKCS#1 private key from DER.
    pub fn register_rsa_pkcs1_private_key_der(
        &mut self,
        der: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let der = der.into();
        if usage.is_empty() {
            return Err(invalid(
                Tag::CryptographicUsageMask,
                "RSA private key registration requires a non-empty CryptographicUsageMask",
            ));
        }
        let rsa = Rsa::private_key_from_der(&der)
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid RSA PKCS#1 DER private key"))?;
        let bits = (rsa.size() * 8) as i32;
        let block = KeyBlock::pkcs1(der)
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .cryptographic_length(bits);
        Ok(self
            .register(ManagedObject::PrivateKey(block))
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .cryptographic_length(bits)
            .cryptographic_usage_mask(usage))
    }

    /// 1.3.6b: Validates and registers an RSA PKCS#1 private key from PEM.
    pub fn register_rsa_pkcs1_private_key_pem(
        &mut self,
        pem: &str,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        ensure_single_pem(pem, &["RSA PRIVATE KEY"], Tag::KeyMaterial)?;
        let rsa = Rsa::private_key_from_pem(pem.as_bytes())
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid RSA PKCS#1 PEM private key"))?;
        let der = rsa
            .private_key_to_der()
            .map_err(|_| invalid(Tag::KeyMaterial, "failed to encode RSA PKCS#1 DER"))?;
        self.register_rsa_pkcs1_private_key_der(Secret::new(der), usage)
    }

    /// 1.3.6c: Validates and registers an RSA PKCS#1 public key from DER.
    pub fn register_rsa_pkcs1_public_key_der(
        &mut self,
        der: impl Into<Vec<u8>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let der = der.into();
        if usage.is_empty() {
            return Err(invalid(
                Tag::CryptographicUsageMask,
                "RSA public key registration requires a non-empty CryptographicUsageMask",
            ));
        }
        let rsa = Rsa::public_key_from_der_pkcs1(&der)
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid RSA PKCS#1 DER public key"))?;
        let bits = (rsa.size() * 8) as i32;
        let block = KeyBlock::pkcs1(Secret::new(der))
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .cryptographic_length(bits);
        Ok(self
            .register(ManagedObject::PublicKey(block))
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .cryptographic_length(bits)
            .cryptographic_usage_mask(usage))
    }

    /// 1.3.6d: Validates and registers an RSA PKCS#1 public key from PEM.
    pub fn register_rsa_pkcs1_public_key_pem(
        &mut self,
        pem: &str,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        ensure_single_pem(pem, &["RSA PUBLIC KEY"], Tag::KeyMaterial)?;
        let rsa = Rsa::public_key_from_pem_pkcs1(pem.as_bytes())
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid RSA PKCS#1 PEM public key"))?;
        let der = rsa
            .public_key_to_der_pkcs1()
            .map_err(|_| invalid(Tag::KeyMaterial, "failed to encode RSA PKCS#1 DER"))?;
        self.register_rsa_pkcs1_public_key_der(der, usage)
    }

    /// 1.3.7a: Validates and registers an EC SEC1 private key (`ECPrivateKey`) from DER.
    pub fn register_ec_private_key_sec1_der(
        &mut self,
        der: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let der = der.into();
        if usage.is_empty() {
            return Err(invalid(
                Tag::CryptographicUsageMask,
                "EC private key registration requires a non-empty CryptographicUsageMask",
            ));
        }
        let ec = EcKey::private_key_from_der(&der)
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid SEC1 EC DER private key"))?;
        let bits = ec.group().degree() as i32;
        let block = KeyBlock::ec_private_key(der)
            .cryptographic_algorithm(CryptographicAlgorithm::Ecdsa)
            .cryptographic_length(bits);
        Ok(self
            .register(ManagedObject::PrivateKey(block))
            .cryptographic_algorithm(CryptographicAlgorithm::Ecdsa)
            .cryptographic_length(bits)
            .cryptographic_usage_mask(usage))
    }

    /// 1.3.7b: Validates and registers an EC SEC1 private key from PEM.
    pub fn register_ec_private_key_sec1_pem(
        &mut self,
        pem: &str,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        ensure_single_pem(pem, &["EC PRIVATE KEY"], Tag::KeyMaterial)?;
        let ec = EcKey::private_key_from_pem(pem.as_bytes())
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid SEC1 EC PEM private key"))?;
        let der = ec
            .private_key_to_der()
            .map_err(|_| invalid(Tag::KeyMaterial, "failed to encode SEC1 EC DER"))?;
        self.register_ec_private_key_sec1_der(Secret::new(der), usage)
    }

    /// 1.3.8a: Validates and registers a SubjectPublicKeyInfo (X.509 SPKI) public key from DER.
    pub fn register_public_key_spki_der(
        &mut self,
        der: impl Into<Vec<u8>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let der = der.into();
        if usage.is_empty() {
            return Err(invalid(
                Tag::CryptographicUsageMask,
                "public key registration requires a non-empty CryptographicUsageMask",
            ));
        }
        let pkey = PKey::public_key_from_der(&der)
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid SPKI DER public key"))?;
        let (alg, bits) = pubkey_algorithm_and_bits(&pkey);
        let block = KeyBlock::x509(Secret::new(der))
            .cryptographic_algorithm(alg)
            .cryptographic_length(bits);
        Ok(self
            .register(ManagedObject::PublicKey(block))
            .cryptographic_algorithm(alg)
            .cryptographic_length(bits)
            .cryptographic_usage_mask(usage))
    }

    /// 1.3.8b: Validates and registers a SubjectPublicKeyInfo (X.509 SPKI) public key from PEM.
    pub fn register_public_key_spki_pem(
        &mut self,
        pem: &str,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        ensure_single_pem(pem, &["PUBLIC KEY"], Tag::KeyMaterial)?;
        let pkey = PKey::public_key_from_pem(pem.as_bytes())
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid SPKI PEM public key"))?;
        let der = pkey
            .public_key_to_der()
            .map_err(|_| invalid(Tag::KeyMaterial, "failed to encode SPKI DER"))?;
        self.register_public_key_spki_der(der, usage)
    }

    /// 1.3.9: Registers a PKCS#12 container as a `PrivateKey` with `KeyFormatType::Pkcs12`.
    pub fn register_pkcs12(
        &mut self,
        p12_bytes: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let p12 = p12_bytes.into();
        if p12.is_empty() {
            return Err(invalid(Tag::KeyMaterial, "PKCS#12 container must not be empty"));
        }
        openssl::pkcs12::Pkcs12::from_der(&p12)
            .map_err(|_| invalid(Tag::KeyMaterial, "invalid PKCS#12 DER structure"))?;
        let block = KeyBlock::pkcs12(p12);
        Ok(self
            .register(ManagedObject::PrivateKey(block))
            .cryptographic_usage_mask(usage))
    }

    /// 1.3.10: Registers a KMIP 3.0 `SeedPrivateKey` (`0x00000018`), enforcing
    /// that at least one of `seed` or `key` is provided and validating NIST seed
    /// lengths for ML-KEM (64 bytes) and ML-DSA (32 bytes).
    pub fn register_seed_private_key(
        &mut self,
        algorithm: CryptographicAlgorithm,
        seed: Option<Secret<Vec<u8>>>,
        key: Option<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        if seed.is_none() && key.is_none() {
            return Err(invalid(
                Tag::KeyMaterial,
                "SeedPrivateKey requires at least one of seed or key",
            ));
        }
        if let Some(ref s) = seed {
            contract::validate_pqc_seed_length(algorithm, s.len())
                .map_err(Error::InvalidRequest)?;
        }
        let block = KeyBlock::seed_private_key(seed, key).cryptographic_algorithm(algorithm);
        Ok(self
            .register(ManagedObject::PrivateKey(block))
            .cryptographic_algorithm(algorithm)
            .cryptographic_usage_mask(usage))
    }

    /// 1.3.11a: Registers a wrapped key (`Register`) with binary wrapped key
    /// material and `KeyWrappingData`.
    pub fn register_wrapped_key(
        &mut self,
        object_type: ObjectType,
        key_format: KeyFormatType,
        wrapped_bytes: impl Into<Vec<u8>>,
        wrapping_data: KeyWrappingData,
        algorithm: Option<CryptographicAlgorithm>,
        length_bits: Option<i32>,
        usage: CryptographicUsageMask,
    ) -> Result<Call<'_, RegisterRequest>, Error> {
        let mut block = KeyBlock::wrapped(
            key_format,
            Secret::new(wrapped_bytes.into()),
            wrapping_data,
        );
        block.cryptographic_algorithm = algorithm.map(Into::into);
        block.cryptographic_length = length_bits;
        let obj = match object_type {
            ObjectType::SymmetricKey => ManagedObject::SymmetricKey(block),
            ObjectType::PrivateKey => ManagedObject::PrivateKey(block),
            ObjectType::PublicKey => ManagedObject::PublicKey(block),
            other => {
                return Err(invalid(
                    Tag::ObjectType,
                    format!("cannot register wrapped key with ObjectType {:?}", other),
                ));
            }
        };
        let mut call = self.register(obj).cryptographic_usage_mask(usage);
        if let Some(alg) = algorithm {
            call = call.cryptographic_algorithm(alg);
        }
        if let Some(bits) = length_bits {
            call = call.cryptographic_length(bits);
        }
        Ok(call)
    }

    /// 1.3.11b: Imports a wrapped key (`Import`) with required `unique_identifier`,
    /// explicit `replace_existing` (never silently overwrites), and `KeyWrapType`.
    #[allow(clippy::too_many_arguments)]
    pub fn import_wrapped_key(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        object_type: ObjectType,
        key_format: KeyFormatType,
        wrapped_bytes: impl Into<Vec<u8>>,
        wrapping_data: KeyWrappingData,
        key_wrap_type: KeyWrapType,
        replace_existing: bool,
    ) -> Result<Call<'_, ImportRequest>, Error> {
        let block = KeyBlock::wrapped(
            key_format,
            Secret::new(wrapped_bytes.into()),
            wrapping_data,
        );
        let obj = match object_type {
            ObjectType::SymmetricKey => ManagedObject::SymmetricKey(block),
            ObjectType::PrivateKey => ManagedObject::PrivateKey(block),
            ObjectType::PublicKey => ManagedObject::PublicKey(block),
            other => {
                return Err(invalid(
                    Tag::ObjectType,
                    format!("cannot import wrapped key with ObjectType {:?}", other),
                ));
            }
        };
        let mut call = self
            .import(unique_identifier, obj)
            .key_wrap_type(key_wrap_type);
        if replace_existing {
            call = call.replace_existing();
        }
        Ok(call)
    }

    /// 1.3.12: Registers a `SecretData` object with `SecretDataType` and
    /// configurable `KeyFormatType` (defaults to `Raw` per OASIS table; pass
    /// `Some(KeyFormatType::Opaque)` for SASED-M-2 2.x profiles).
    pub fn register_secret_data(
        &mut self,
        kind: SecretDataType,
        bytes: impl Into<Secret<Vec<u8>>>,
        format: Option<KeyFormatType>,
    ) -> Call<'_, RegisterRequest> {
        let key_format = format.unwrap_or(KeyFormatType::Raw);
        let mut block = KeyBlock::raw(bytes, CryptographicAlgorithm::Aes, 0);
        block.key_format_type = key_format.into();
        block.cryptographic_algorithm = None;
        block.cryptographic_length = None;
        let obj = ManagedObject::SecretData(SecretData {
            secret_data_type: kind.into(),
            key_block: block,
        });
        self.register(obj)
    }

    /// 1.3.13: Registers an `OpaqueObject` preserving `OpaqueDataType` and value.
    pub fn register_opaque_object(
        &mut self,
        opaque_data_type: u32,
        bytes: impl Into<Secret<Vec<u8>>>,
    ) -> Call<'_, RegisterRequest> {
        let obj = ManagedObject::OpaqueObject(OpaqueObject {
            opaque_data_type,
            opaque_data_value: bytes.into(),
        });
        self.register(obj)
    }
}
