//! What [`FakeServer::post_quantum`] turns on: Create Key Pair of ML-DSA and
//! ML-KEM, Sign, Signature Verify, Encapsulate, Decapsulate, Derive Key (the
//! method *HMAC*, with SHA-256), and Encrypt and Decrypt with AES-GCM.
//!
//! Every result is a real one, unlike the rest of the fake server's: ML-DSA
//! and ML-KEM are those of the program `openssl` (3.5 or later: the crate
//! `openssl` has no safe call for ML-KEM, and the workspace has no unsafe
//! code), HMAC and AES-GCM those of the crate. [`available`] says whether
//! this machine has that program; without it there is no such server, and
//! the tests that need one say so and are skipped.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::{KeyMaterial, KeyValue, SecretData};
use kmipkit::protocol::operations::{
    DecapsulateRequest, DecapsulateResponse, DeriveKeyRequest, DeriveKeyResponse,
    EncapsulateRequest, EncapsulateResponse,
};
use kmipkit::spec::{
    CryptographicUsageMask, DerivationMethod, KeyFormatType, Mask, SecretDataType,
};
use openssl::pkey::PKey;
use openssl::symm::Cipher;

use super::*;

/// Whether the program `openssl` has ML-DSA and ML-KEM.
pub fn available() -> bool {
    ["ML-DSA-65", "ML-KEM-768"].iter().all(|algorithm| {
        Command::new("openssl")
            .args(["genpkey", "-algorithm", algorithm])
            .output()
            .is_ok_and(|made| made.status.success())
    })
}

/// A directory for the files of one run of `openssl`, removed when dropped.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("kmipkit-post-quantum-{}-{number}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        fs::create_dir_all(&folder).unwrap();
        Folder(folder)
    }

    fn write(&self, name: &str, contents: &[u8]) {
        fs::write(self.0.join(name), contents).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    /// Whether `openssl` with `arguments`, split at the spaces, succeeds.
    fn openssl(&self, arguments: &str) -> bool {
        let run = Command::new("openssl")
            .args(arguments.split(' '))
            .current_dir(&self.0)
            .output();
        run.unwrap().status.success()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn refused(message: &str) -> Failure {
    (ResultReason::CryptographicFailure, message.to_string())
}

fn bytes(data: Option<Data>) -> Result<Vec<u8>, Failure> {
    match data {
        Some(Data::Bytes(data)) => Ok(data.to_vec()),
        _ => Err((ResultReason::InvalidField, "the Data is missing".into())),
    }
}

/// How PKCS#8 starts with the seed alone (RFC 9881 and RFC 9935), up to it.
const SEED_OF_ML_DSA_65: &[u8] =
    b"\x30\x34\x02\x01\x00\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x04\x22\x80\x20";
const SEED_OF_ML_KEM_768: &[u8] =
    b"\x30\x54\x02\x01\x00\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x02\x04\x42\x80\x40";

/// A post-quantum private key in the format asked for: PKCS#8 or, since KMIP
/// 3.0, *Seed Private Key*. Any other object or format, as it is.
pub(super) fn in_format(
    object: ManagedObject,
    attributes: &[Attribute],
    format: Option<Enumerated<KeyFormatType>>,
) -> Result<ManagedObject, Failure> {
    let algorithm = attributes.iter().find_map(|attribute| match attribute {
        Attribute::CryptographicAlgorithm(algorithm) => algorithm.known(),
        _ => None,
    });
    let (Some(algorithm), ManagedObject::PrivateKey(block)) = (algorithm, &object) else {
        return Ok(object);
    };
    let start = match algorithm {
        CryptographicAlgorithm::MlDsa65 => SEED_OF_ML_DSA_65,
        CryptographicAlgorithm::MlKem768 => SEED_OF_ML_KEM_768,
        _ => return Ok(object),
    };
    let length = usize::from(start[start.len() - 1]);
    let unreadable = || refused("the private key has no seed where it is expected");
    let block = match (
        format.and_then(|format| format.known()),
        block.key_material(),
    ) {
        (Some(KeyFormatType::Pkcs8), Some(KeyMaterial::SeedPrivateKey { seed, .. })) => {
            let seed = seed.as_ref().filter(|seed| seed.len() == length);
            let seed = seed.ok_or_else(unreadable)?;
            KeyBlock::new(KeyFormatType::Pkcs8, [start, &seed[..]].concat())
        }
        // The seed and the key, as the program writes them.
        (Some(KeyFormatType::SeedPrivateKey), Some(KeyMaterial::Bytes(der))) => {
            let seed = der.get(30..30 + length).ok_or_else(unreadable)?;
            let key = der.get(30 + length + 4..).ok_or_else(unreadable)?;
            let material = KeyMaterial::SeedPrivateKey {
                seed: Some(seed.to_vec().into()),
                key: Some(key.to_vec().into()),
            };
            let mut block = KeyBlock::new(KeyFormatType::SeedPrivateKey, Vec::new());
            block.key_value = Some(KeyValue::Plain {
                key_material: material,
                attributes: Vec::new(),
            });
            block
        }
        _ => return Ok(object),
    };
    Ok(ManagedObject::PrivateKey(
        block.cryptographic_algorithm(algorithm),
    ))
}

impl FakeServer {
    /// The bytes of the key `id`, if it is Active and has *Key Agreement* or
    /// one of `others`: KMIP does not say which one a KEM needs.
    fn for_a_kem(&self, id: &str, others: [CryptographicUsageMask; 2]) -> Result<Vec<u8>, Failure> {
        let first = self.usable(id, CryptographicUsageMask::KEY_AGREEMENT);
        first
            .or_else(|_| self.usable(id, others[0]))
            .or_else(|_| self.usable(id, others[1]))
    }

    /// The bytes of the key `id`, if it is Active and has one of `usage`.
    pub(super) fn usable(
        &self,
        id: &str,
        usage: CryptographicUsageMask,
    ) -> Result<Vec<u8>, Failure> {
        let stored = self.object(id)?;
        let allowed = stored.attributes.iter().any(
            |attribute| matches!(attribute, Attribute::CryptographicUsageMask(mask) if mask.contains(usage)),
        );
        if !allowed {
            let reason = ResultReason::IncompatibleCryptographicUsageMask;
            return Err((reason, format!("{id} is not for {usage:?}")));
        }
        let active = stored.state == State::Active
            || stored.attributes.iter().any(
                |attribute| matches!(attribute, Attribute::ActivationDate(date) if *date <= today()),
            );
        if !active {
            let reason = ResultReason::WrongKeyLifecycleState;
            return Err((reason, format!("{id} is not active")));
        }
        let object = match self.post_quantum {
            true => in_format(
                stored.object.clone(),
                &stored.attributes,
                Some(KeyFormatType::Pkcs8.into()),
            )?,
            false => stored.object.clone(),
        };
        let object = moving::in_pkcs8(object);
        Ok(object.key_bytes().unwrap_or_default().to_vec())
    }

    pub(super) fn pq_create_key_pair(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = CreateKeyPairRequest::decode(fields, version).map_err(invalid)?;
        self.free_for_two(&request)?;
        let common = request.common_attributes.unwrap_or_default();
        let algorithm = common.iter().find_map(|attribute| match attribute {
            Attribute::CryptographicAlgorithm(algorithm) => algorithm.known(),
            _ => None,
        });
        let name = match algorithm {
            Some(CryptographicAlgorithm::MlDsa65) => "ML-DSA-65",
            Some(CryptographicAlgorithm::MlKem768) => "ML-KEM-768",
            _ => {
                let reason = ResultReason::InvalidField;
                return Err((reason, "only ML-DSA-65 and ML-KEM-768".into()));
            }
        };
        let folder = Folder::new();
        if self.pretends_kem && algorithm == Some(CryptographicAlgorithm::MlKem768) {
            folder.write("private", &real::random_key(256));
            folder.write("public", &real::random_key(256));
        } else if !folder.openssl(&format!(
            "genpkey -algorithm {name} -outform DER -out private"
        )) || !folder
            .openssl("pkey -inform DER -in private -pubout -outform DER -out public")
        {
            return Err(refused("openssl made no key pair"));
        }
        let block = |file: &str, format| {
            let mut block = KeyBlock::opaque(folder.read(file));
            block.key_format_type = KeyFormatType::into(format);
            block.cryptographic_algorithm = algorithm.map(Into::into);
            block
        };
        let with = |own: Option<Vec<Attribute>>| [common.clone(), own.unwrap_or_default()].concat();
        let private = self.store(
            ManagedObject::PrivateKey(block("private", KeyFormatType::Pkcs8)),
            with(request.private_key_attributes),
        );
        let public = self.store(
            ManagedObject::PublicKey(block("public", KeyFormatType::X509)),
            with(request.public_key_attributes),
        );
        self.link(&private, LinkType::PublicKeyLink, &public, version);
        self.link(&public, LinkType::PrivateKeyLink, &private, version);
        CreateKeyPairResponse {
            private_key_unique_identifier: private.into(),
            public_key_unique_identifier: public.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(version)
        .map_err(invalid)
    }

    pub(super) fn pq_sign(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = SignRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        let key = self.usable(&id, CryptographicUsageMask::SIGN)?;
        if PKey::private_key_from_der(&key).is_ok_and(|key| key.rsa().is_ok()) {
            let response = SignResponse {
                signature_data: Some(real::sign(&key, &request, false)?),
                unique_identifier: Some(id.into()),
                ..Default::default()
            };
            return response.encode(version).map_err(invalid);
        }
        let folder = Folder::new();
        folder.write("key", &key);
        folder.write("data", &bytes(request.data)?);
        let context = context_of(request.cryptographic_parameters.as_ref());
        if !folder.openssl(&format!(
            "pkeyutl -sign -rawin -keyform DER -inkey key -in data -out signature{context}"
        )) {
            return Err(refused("openssl does not sign with this key"));
        }
        let response = SignResponse {
            signature_data: Some(folder.read("signature")),
            unique_identifier: Some(id.into()),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    pub(super) fn pq_signature_verify(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = SignatureVerifyRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        let key = self.usable(&id, CryptographicUsageMask::VERIFY)?;
        let valid = if PKey::public_key_from_der(&key).is_ok_and(|key| key.rsa().is_ok()) {
            real::verify(&key, &request)?
        } else {
            let folder = Folder::new();
            folder.write("key", &key);
            folder.write("data", &bytes(request.data)?);
            folder.write("signature", &request.signature_data.unwrap_or_default());
            let context = context_of(request.cryptographic_parameters.as_ref());
            folder.openssl(&format!(
                "pkeyutl -verify -rawin -pubin -keyform DER -inkey key -in data \
                 -sigfile signature{context}"
            ))
        };
        let validity = match valid {
            true => spec::ValidityIndicator::Valid,
            false => spec::ValidityIndicator::Invalid,
        };
        let response = SignatureVerifyResponse {
            unique_identifier: Some(id.into()),
            validity_indicator: Some(validity.into()),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    /// The *Secret Data* of a shared secret: its identifier.
    fn keep_secret(&mut self, secret: Vec<u8>, attributes: Option<Vec<Attribute>>) -> String {
        let secret = SecretData::new(SecretDataType::Seed, KeyBlock::opaque(secret));
        self.store(
            ManagedObject::SecretData(secret),
            attributes.unwrap_or_default(),
        )
    }

    pub(super) fn pq_encapsulate(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = EncapsulateRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(Some(request.unique_identifier))?;
        let folder = Folder::new();
        let key = self.for_a_kem(
            &id,
            [
                CryptographicUsageMask::ENCRYPT,
                CryptographicUsageMask::WRAP_KEY,
            ],
        )?;
        folder.write("key", &key);
        if self.pretends_kem {
            let data = real::random_key(1088 * 8);
            folder.write("data", &data);
            folder.write("secret", &openssl::sha::sha256(&data));
        } else if !folder
            .openssl("pkeyutl -encap -pubin -keyform DER -inkey key -out data -secret secret")
        {
            return Err(refused("openssl does not encapsulate with this key"));
        }
        let secret = self.keep_secret(folder.read("secret"), request.attributes);
        EncapsulateResponse {
            unique_identifier: secret.into(),
            data: folder.read("data").into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(version)
        .map_err(invalid)
    }

    pub(super) fn pq_decapsulate(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = DecapsulateRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(Some(request.unique_identifier))?;
        let folder = Folder::new();
        let key = self.for_a_kem(
            &id,
            [
                CryptographicUsageMask::DECRYPT,
                CryptographicUsageMask::UNWRAP_KEY,
            ],
        )?;
        folder.write("key", &key);
        folder.write("data", &request.data);
        if self.pretends_kem {
            folder.write("secret", &openssl::sha::sha256(&request.data));
        } else if !folder.openssl("pkeyutl -decap -keyform DER -inkey key -in data -secret secret")
        {
            return Err(refused("openssl does not decapsulate this"));
        }
        let secret = self.keep_secret(folder.read("secret"), request.attributes);
        DecapsulateResponse {
            unique_identifier: secret.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(version)
        .map_err(invalid)
    }

    /// The method *HMAC*: the HMAC-SHA-256 of the *Derivation Data* with the
    /// secret as its key. And *HKDF*, with SHA-256 and no *Salt*.
    pub(super) fn pq_derive_key(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = DeriveKeyRequest::decode(fields, version).map_err(invalid)?;
        let [secret] = &request.unique_identifiers[..] else {
            return Err((ResultReason::InvalidField, "one secret".into()));
        };
        let id = self.target(Some(secret.clone()))?;
        let secret = self.usable(&id, CryptographicUsageMask::DERIVE_KEY)?;
        let bits = length_of(&request.attributes).unwrap_or_default();
        let hkdf = request.derivation_method == DerivationMethod::Hkdf;
        if !(hkdf && matches!(bits, 128 | 192 | 256)
            || request.derivation_method == DerivationMethod::Hmac && bits == 256)
        {
            let message = "only the Derivation Methods HKDF, and HMAC for 256 bits";
            return Err((ResultReason::InvalidField, message.into()));
        }
        let data = &request.derivation_parameters.derivation_data;
        let data: Vec<u8> = data.iter().flat_map(|part| part.to_vec()).collect();
        let mut key = match hkdf {
            true => self::hkdf(&secret, &data),
            false => hmac(&secret, &data),
        };
        key.truncate(bits as usize / 8);
        let key = KeyBlock::raw(key, CryptographicAlgorithm::Aes, bits);
        let id = self.store(ManagedObject::SymmetricKey(key), request.attributes);
        DeriveKeyResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(version)
        .map_err(invalid)
    }

    pub(super) fn pq_encrypt(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = EncryptRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let key = self.usable(&id, CryptographicUsageMask::ENCRYPT)?;
        let parameters = self.parameters(&id, request.cryptographic_parameters)?;
        let iv = match request.iv_counter_nonce {
            Some(iv) => iv,
            None if parameters.random_iv == Some(true) || self.makes_ivs => real::random_iv(),
            None => return Err(no_iv()),
        };
        let mut tag = vec![0; 16];
        let additional = request.authenticated_encryption_additional_data;
        let data = openssl::symm::encrypt_aead(
            gcm(&key),
            &key,
            Some(&iv),
            &additional.unwrap_or_default(),
            &bytes(request.data)?,
            &mut tag,
        )
        .map_err(|_| refused("not encrypted"))?;
        let response = EncryptResponse {
            unique_identifier: Some(id.into()),
            data: Some(Secret::new(data)),
            iv_counter_nonce: Some(iv),
            authenticated_encryption_tag: Some(tag),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    pub(super) fn pq_decrypt(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = DecryptRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let key = self.usable(&id, CryptographicUsageMask::DECRYPT)?;
        self.parameters(&id, request.cryptographic_parameters)?;
        let additional = request.authenticated_encryption_additional_data;
        let data = openssl::symm::decrypt_aead(
            gcm(&key),
            &key,
            request.iv_counter_nonce.as_deref(),
            &additional.unwrap_or_default(),
            &bytes(request.data)?,
            &request.authenticated_encryption_tag.unwrap_or_default(),
        )
        .map_err(|_| refused("the tag is not of this data and this key"))?;
        let response = DecryptResponse {
            unique_identifier: Some(id.into()),
            data: Some(Secret::new(data)),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }
}

/// The option of `pkeyutl` for the *Context String* of KMIP 3.0.
fn context_of(parameters: Option<&CryptographicParameters>) -> String {
    let context = parameters.and_then(|parameters| parameters.context_string.as_ref());
    context.map_or(String::new(), |context| {
        let hexadecimal: String = context.iter().map(|byte| format!("{byte:02x}")).collect();
        format!(" -pkeyopt hexcontext-string:{hexadecimal}")
    })
}

/// AES-GCM for a key as long as this.
fn gcm(key: &[u8]) -> Cipher {
    match key.len() {
        16 => Cipher::aes_128_gcm(),
        24 => Cipher::aes_192_gcm(),
        _ => Cipher::aes_256_gcm(),
    }
}

/// HKDF-SHA-256 (RFC 5869) without a salt: its first 32 bytes.
pub fn hkdf(secret: &[u8], information: &[u8]) -> Vec<u8> {
    hmac(&hmac(&[0; 32], secret), &[information, &[1]].concat())
}

pub(super) fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = openssl::pkey::PKey::hmac(key).unwrap();
    let digest = openssl::hash::MessageDigest::sha256();
    let mut signer = openssl::sign::Signer::new(digest, &key).unwrap();
    signer.sign_oneshot_to_vec(data).unwrap()
}
