//! Taking a key of your own KMS to a cloud (*bring your own key*), wrapped
//! in the form AWS KMS, Azure Key Vault and Google Cloud KMS import, without
//! the key being in clear outside the KMS.
//!
//! The cloud gives a public key to wrap with. [`wrap`] registers it in the
//! KMS, has the KMS wrap the key for it, and gives the bytes of the file
//! that the command line of the cloud imports. The program never has the key,
//! nor any that opens it.
//!
//! ```no_run
//! # fn example(client: &mut kmipkit::Client) -> Result<(), Box<dyn std::error::Error>> {
//! use kmipkit::byok::{self, Cloud};
//!
//! let wrapping_key = std::fs::read("WrappingPublicKey.bin")?;
//! let wrapped = byok::wrap(client, "the-key-id", Cloud::Aws, &wrapping_key)?;
//! std::fs::write("EncryptedKeyMaterial.bin", wrapped)?;
//! # Ok(()) }
//! ```
//!
//! [`docs/byok.md`] has the commands of each cloud before and after, what a
//! KMS has to support, and what does not work. It calls no cloud, and is
//! synchronous only.
//!
//! [`docs/byok.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/byok.md

use openssl::pkey::{Id, PKey, Public};

use crate::client::{
    CallOptions, Interrupted, Left, Quoted, UnreadableAttributes, may_have_been_done,
};
use crate::jws::base64url;
use crate::protocol::Identifier;
use crate::protocol::attributes::{Attribute, CryptographicParameters, RevocationReason};
use crate::protocol::objects::{KeyBlock, KeyInformation, KeyValue, ManagedObject};
use crate::protocol::operations::{GetAttributesRequest, KeyWrappingSpecification};
use crate::signing::crypto;
use crate::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, EncodingOption, Enumeration,
    HashingAlgorithm, KeyFormatType, MaskGenerator, ObjectType, Operation, PaddingMethod,
    RecommendedCurve, ResultReason, RevocationReasonCode, Tag, WrappingMethod,
};
use crate::{Client, Error};

/// The cloud a key is wrapped for. A later version may have more.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cloud<'a> {
    /// AWS KMS: the encrypted key material of `aws kms import-key-material`.
    Aws,
    /// Azure Key Vault and Managed HSM: the key transfer blob (`.byok`) of
    /// `az keyvault key import`.
    Azure {
        /// The key identifier (`kid`) of the key exchange key, with its
        /// version: `https://VAULT.vault.azure.net/keys/NAME/VERSION`. It goes
        /// in the blob.
        kek_id: &'a str,
    },
    /// Google Cloud KMS: the wrapped key file of
    /// `gcloud kms keys versions import`.
    Google,
}

/// Has the KMS wrap `key` (its *Unique Identifier*) for `cloud`, and gives the
/// bytes of the file the cloud imports.
///
/// `wrapping_key` is the public key the cloud gave, in PEM or DER
/// (SubjectPublicKeyInfo). The key decides how it is wrapped, and the cloud
/// has to be told the same ([`docs/byok.md`] has the commands):
///
/// | Key | AWS and Google | Azure |
/// |---|---|---|
/// | Symmetric (AES, HMAC) | RSA-OAEP with SHA-256 | RSA AES key wrap with SHA-1 |
/// | Private (RSA, EC, Ed25519) | RSA AES key wrap with SHA-256 | RSA AES key wrap with SHA-1 |
///
/// It asks the KMS for the key's algorithm and length, and refuses with
/// [`Error::Key`] what the cloud does not import, before anything is made.
/// Then it registers `wrapping_key` and, for *RSA AES key wrap*, creates an
/// AES key that is used once; both are named `kmipkit-byok-...`, and destroyed
/// at the end, also after an error. `key` itself is not changed.
///
/// A request that fails after that is [`Error::Interrupted`], which says at which
/// step, what the KMS lacks and, in [`left`](crate::client::Interrupted::left),
/// what could not be destroyed. The key is never asked
/// for in clear: a KMS that cannot wrap it is an error, and so is one that
/// answers with a key that is not wrapped.
///
/// [`docs/byok.md`]: https://github.com/garaguv/KMIPKit/blob/main/docs/byok.md
pub fn wrap(
    client: &mut Client,
    key: impl Into<Identifier>,
    cloud: Cloud<'_>,
    wrapping_key: &[u8],
) -> Result<Vec<u8>, Error> {
    client.whole_call(|client| {
        let key = key.into();
        key.outside_a_batch().map_err(Error::InvalidRequest)?;
        let wrapping_key = public_key(cloud, wrapping_key)?;
        if let Cloud::Azure { kek_id } = cloud {
            check_kek_id(kek_id)?;
        }
        let target = Target::read(client, &key, cloud)?;
        let mut run = Run {
            client,
            made: Vec::new(),
        };
        let wrapped = run.wrap(&target, cloud, &wrapping_key);
        run.clean(wrapped)
    })
}

impl Cloud<'_> {
    fn name(self) -> &'static str {
        match self {
            Cloud::Aws => "AWS KMS",
            Cloud::Azure { .. } => "Azure Key Vault",
            Cloud::Google => "Google Cloud KMS",
        }
    }

    /// What it imports, for the error of what it does not.
    fn takes(self) -> &'static str {
        match self {
            Cloud::Aws => {
                "AES keys of 256 bits; HMAC keys of SHA-224, SHA-256, SHA-384 or SHA-512, at \
                 least as long as the hash and of 1024 bits at most; and private keys of RSA \
                 (2048, 3072 or 4096 bits), P-256, P-384, P-521, secp256k1 or Ed25519"
            }
            Cloud::Azure { .. } => {
                "private keys of RSA (2048, 3072 or 4096 bits), P-256, P-384, P-521 or \
                 secp256k1; and, in a Managed HSM, AES keys of 128, 192 or 256 bits"
            }
            Cloud::Google => {
                "AES keys of 128 or 256 bits; HMAC keys of SHA-1, SHA-224, SHA-256, SHA-384 or \
                 SHA-512, as long as the hash; and private keys of RSA (2048, 3072 or 4096 \
                 bits), P-256, P-384, secp256k1 or Ed25519"
            }
        }
    }

    fn imports(
        self,
        kind: ObjectType,
        algorithm: CryptographicAlgorithm,
        bits: i32,
        curve: Option<RecommendedCurve>,
    ) -> bool {
        use CryptographicAlgorithm as A;
        let hmac = |hash: i32| match self {
            Cloud::Aws => hash >= 224 && (hash..=1024).contains(&bits) && bits % 8 == 0,
            Cloud::Azure { .. } => false,
            Cloud::Google => bits == hash,
        };
        match (kind, algorithm) {
            (ObjectType::SymmetricKey, A::Aes) => match self {
                Cloud::Aws => bits == 256,
                Cloud::Azure { .. } => matches!(bits, 128 | 192 | 256),
                Cloud::Google => matches!(bits, 128 | 256),
            },
            (ObjectType::SymmetricKey, A::HmacSha1) => hmac(160),
            (ObjectType::SymmetricKey, A::HmacSha224) => hmac(224),
            (ObjectType::SymmetricKey, A::HmacSha256) => hmac(256),
            (ObjectType::SymmetricKey, A::HmacSha384) => hmac(384),
            (ObjectType::SymmetricKey, A::HmacSha512) => hmac(512),
            (ObjectType::PrivateKey, A::Rsa) => matches!(bits, 2048 | 3072 | 4096),
            (ObjectType::PrivateKey, A::Ed25519) => !matches!(self, Cloud::Azure { .. }),
            (ObjectType::PrivateKey, A::Ec | A::Ecdsa | A::Ecdh) => match (curve, bits) {
                (Some(RecommendedCurve::P256 | RecommendedCurve::Secp256k1), _)
                | (Some(RecommendedCurve::P384), _)
                | (None, 256 | 384) => true,
                (Some(RecommendedCurve::P521), _) | (None, 521) => self != Cloud::Google,
                _ => false,
            },
            _ => false,
        }
    }
}

/// The public key the cloud gave: RSA, of a length it uses.
fn public_key(cloud: Cloud<'_>, given: &[u8]) -> Result<PKey<Public>, Error> {
    let key = PKey::public_key_from_pem(given)
        .or_else(|_| PKey::public_key_from_der(given))
        .map_err(|_| {
            Error::Key(
                "the wrapping key is not a public key in PEM or DER (SubjectPublicKeyInfo); what \
                 the command line of AWS prints is in base64, and is decoded first"
                    .into(),
            )
        })?;
    let lengths: &[u32] = match cloud {
        Cloud::Google => &[3072, 4096],
        _ => &[2048, 3072, 4096],
    };
    if key.id() != Id::RSA || !lengths.contains(&key.bits()) {
        return Err(Error::Key(format!(
            "the wrapping key is not one of {}: those are RSA keys of {} bits",
            cloud.name(),
            match cloud {
                Cloud::Google => "3072 or 4096",
                _ => "2048, 3072 or 4096",
            }
        )));
    }
    Ok(key)
}

/// Refuses what is not a key identifier with its version: Azure finds with it
/// the key that opens the blob. What is accepted needs no escape in JSON.
fn check_kek_id(kek_id: &str) -> Result<(), Error> {
    let parts = kek_id
        .strip_prefix("https://")
        .map(|rest| rest.split('/').collect::<Vec<_>>());
    let plain = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-.:".contains(&byte))
    };
    match parts.as_deref() {
        Some([host, "keys", name, version]) if [host, name, version].iter().all(|p| plain(p)) => {
            Ok(())
        }
        _ => Err(Error::Key(
            "the identifier of the key exchange key is not one of Azure: it is the `kid` that \
             `az keyvault key create` prints, https://VAULT.vault.azure.net/keys/NAME/VERSION"
                .into(),
        )),
    }
}

/// The key to wrap, as the KMS says it is.
struct Target<'a> {
    id: &'a Identifier,
    private: bool,
    /// How long the key is, in bytes; of a private one, its secret number.
    size: usize,
}

impl<'a> Target<'a> {
    /// Reads what the key is, with one *Get Attributes* and, of an EC key,
    /// another for its curve.
    fn read(
        client: &mut Client,
        id: &'a Identifier,
        cloud: Cloud<'_>,
    ) -> Result<Target<'a>, Error> {
        let mut read = |tags: &[Tag]| {
            let request = GetAttributesRequest {
                unique_identifier: Some(id.into()),
                attribute_references: tags.iter().map(|tag| (*tag).into()).collect(),
            };
            // An attribute that was not asked for and cannot be read is no reason
            // to stop, as in `Client::retire`.
            let options = CallOptions::new().unreadable_attributes(UnreadableAttributes::Keep);
            client
                .send_with(&request, &options)
                .map(|answer| answer.attributes)
        };
        let (mut kind, mut algorithm, mut bits, mut curve) = (None, None, 0, None);
        for attribute in read(&[
            Tag::ObjectType,
            Tag::CryptographicAlgorithm,
            Tag::CryptographicLength,
        ])? {
            match attribute {
                Attribute::ObjectType(value) => kind = Some(value),
                Attribute::CryptographicAlgorithm(value) => algorithm = Some(value),
                Attribute::CryptographicLength(value) => bits = value,
                _ => {}
            }
        }
        let known = algorithm.and_then(|algorithm| algorithm.known());
        if let Some(
            CryptographicAlgorithm::Ec
            | CryptographicAlgorithm::Ecdsa
            | CryptographicAlgorithm::Ecdh,
        ) = known
        {
            // Not every server has this attribute: then the length decides,
            // and the cloud checks the curve.
            match read(&[Tag::CryptographicDomainParameters]) {
                Ok(attributes) => {
                    curve = attributes.iter().find_map(|attribute| match attribute {
                        Attribute::CryptographicDomainParameters(domain) => {
                            domain.recommended_curve
                        }
                        _ => None,
                    });
                }
                Err(error) if error.is_server() => {}
                Err(error) => return Err(error),
            }
        }
        let imported = match (kind.and_then(|kind| kind.known()), known) {
            (Some(kind), Some(algorithm)) => match curve.map(|curve| curve.known()) {
                // A curve this library does not know is none of the clouds'.
                Some(None) => false,
                curve => cloud.imports(kind, algorithm, bits, curve.flatten()),
            },
            _ => false,
        };
        if !imported {
            let said = |what: Option<String>| what.unwrap_or_else(|| "unknown".into());
            return Err(Error::Key(format!(
                "{} does not import the key `{id}`: its Object Type is {}, its algorithm {}, its \
                 length {bits} bits{}. It imports {}",
                cloud.name(),
                said(kind.map(|kind| kind.to_string())),
                said(algorithm.map(|algorithm| algorithm.to_string())),
                curve.map_or(String::new(), |curve| format!(" and its curve {curve}")),
                cloud.takes()
            )));
        }
        // The length a server says of a curve may be another, or none.
        let size = match (known, curve.and_then(|curve| curve.known())) {
            (Some(CryptographicAlgorithm::Ed25519), _)
            | (_, Some(RecommendedCurve::P256 | RecommendedCurve::Secp256k1)) => 32,
            (_, Some(RecommendedCurve::P384)) => 48,
            (_, Some(RecommendedCurve::P521)) => 66,
            _ => bits as usize / 8,
        };
        Ok(Target {
            id,
            private: kind.is_some_and(|kind| kind == ObjectType::PrivateKey),
            size,
        })
    }
}

/// RSA-OAEP with `hash`, which is also that of its mask. What is not said is
/// something else in KMIP: the mask is with SHA-1 (KMIP 2.1 §4.16, 3.0 §4.18).
fn oaep(hash: HashingAlgorithm) -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Rsa.into()),
        padding_method: Some(PaddingMethod::Oaep.into()),
        hashing_algorithm: Some(hash.into()),
        mask_generator: Some(MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: Some(hash.into()),
        ..Default::default()
    }
}

/// AES Key Wrap with Padding (RFC 5649).
fn key_wrap() -> CryptographicParameters {
    CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding.into()),
        ..Default::default()
    }
}

/// How many bytes RFC 5649 gives for `length`.
fn key_wrapped(length: usize) -> usize {
    length.div_ceil(8) * 8 + 8
}

/// The requests that make something, and what they made.
struct Run<'c> {
    client: &'c mut Client,
    made: Vec<Made>,
}

/// An object of the call.
struct Made {
    id: Identifier,
    name: String,
    object_type: ObjectType,
}

impl Run<'_> {
    fn wrap(
        &mut self,
        target: &Target<'_>,
        cloud: Cloud<'_>,
        wrapping_key: &PKey<Public>,
    ) -> Result<Vec<u8>, Error> {
        // Azure says SHA-1 in its specification, and nothing else.
        let hash = match cloud {
            Cloud::Azure { .. } => HashingAlgorithm::Sha1,
            _ => HashingAlgorithm::Sha256,
        };
        let format = match target.private {
            true => KeyFormatType::Pkcs8,
            false => KeyFormatType::Raw,
        };
        let mut suffix = [0; 8];
        openssl::rand::rand_bytes(&mut suffix).map_err(|error| crypto(&error))?;
        let suffix = u64::from_ne_bytes(suffix);

        let rsa = self.register(wrapping_key, &oaep(hash), suffix)?;
        let rsa_size = wrapping_key.size();
        let doing = format!("wrapping the key for {}", cloud.name());
        let by_rsa = format!(
            "it takes a KMS whose Get wraps a key with an RSA public key and RSA-OAEP with {}",
            hash.name()
        );
        let direct = !target.private && !matches!(cloud, Cloud::Azure { .. });
        if direct {
            return self.get_wrapped(target.id, format, &rsa, oaep(hash), &doing, &by_rsa, |n| {
                n == rsa_size
            });
        }

        let aes = self.create(suffix)?;
        let once = "wrapping the AES key that is used once with the key of the cloud";
        let mut wrapped = self.get_wrapped(
            &aes,
            KeyFormatType::Raw,
            &rsa,
            oaep(hash),
            once,
            &by_rsa,
            |n| n == rsa_size,
        )?;
        let by_aes = "it takes a KMS whose Get wraps a key with AES Key Wrap with Padding (RFC \
                      5649) and, of a private key, gives it in PKCS#8";
        wrapped.extend(self.get_wrapped(
            target.id,
            format,
            &aes,
            key_wrap(),
            &doing,
            by_aes,
            |n| match target.private {
                true => n % 8 == 0 && n > key_wrapped(target.size),
                false => n == key_wrapped(target.size),
            },
        )?);
        Ok(match cloud {
            Cloud::Azure { kek_id } => transfer_blob(kek_id, &wrapped),
            _ => wrapped,
        })
    }

    /// Registers the public key of the cloud and activates it.
    ///
    /// Its *Cryptographic Parameters* are those it is then used with: a server
    /// refuses others, or any if it has none (KMIP 2.1 §7.18, 3.0 §7.19).
    fn register(
        &mut self,
        key: &PKey<Public>,
        parameters: &CryptographicParameters,
        suffix: u64,
    ) -> Result<Identifier, Error> {
        let der = key.public_key_to_der().map_err(|error| crypto(&error))?;
        let bits = key.bits() as i32;
        let block = KeyBlock::new(KeyFormatType::X509, der)
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .cryptographic_length(bits);
        let name = format!("kmipkit-byok-{suffix:016x}-rsa");
        let made = self
            .client
            .register(ManagedObject::PublicKey(block))
            .attribute(Attribute::CryptographicAlgorithm(
                CryptographicAlgorithm::Rsa.into(),
            ))
            .attribute(Attribute::CryptographicLength(bits))
            .name(&name)
            .usage(CryptographicUsageMask::WRAP_KEY)
            .attribute(Attribute::CryptographicParameters(parameters.clone()))
            .once()
            .send()
            .map(|made| made.unique_identifier);
        let doing = "registering the public key of the cloud";
        self.keep(
            Operation::Register,
            made,
            doing,
            name,
            ObjectType::PublicKey,
        )
    }

    /// Creates the AES key that is used once and activates it. It may leave the
    /// KMS (*Extractable*), wrapped only (*Sensitive*).
    fn create(&mut self, suffix: u64) -> Result<Identifier, Error> {
        let name = format!("kmipkit-byok-{suffix:016x}-aes");
        let made = self
            .client
            .create_aes_key(256)
            .name(&name)
            .usage(CryptographicUsageMask::WRAP_KEY)
            .attribute(Attribute::CryptographicParameters(key_wrap()))
            .attribute(Attribute::Sensitive(true))
            .attribute(Attribute::Extractable(true))
            .once()
            .send()
            .map(|made| made.unique_identifier);
        let doing = "creating the AES key that is used once";
        self.keep(
            Operation::Create,
            made,
            doing,
            name,
            ObjectType::SymmetricKey,
        )
    }

    /// Remembers what was made, to destroy it, and activates it.
    fn keep(
        &mut self,
        during: Operation,
        made: Result<Identifier, Error>,
        doing: &str,
        name: String,
        object_type: ObjectType,
    ) -> Result<Identifier, Error> {
        let id = match made {
            Ok(id) => id,
            Err(error) => {
                // Its answer did not come: whether it was made is not known.
                let left = may_have_been_done(&error).then(|| Left {
                    object: None,
                    name: Some(name),
                    object_type,
                    sure: false,
                    why: "the answer of the request that makes it did not come".into(),
                });
                return Err(Interrupted {
                    left: left.into_iter().collect(),
                    ..stopped(during, doing, None, error)
                }
                .into());
            }
        };
        self.made.push(Made {
            id: id.clone(),
            name,
            object_type,
        });
        match self.client.activate(id.clone()).once().send() {
            // A server that makes its keys Active already.
            Err(Error::Server {
                reason: Some(reason),
                ..
            }) if reason == ResultReason::WrongKeyLifecycleState => Ok(id),
            Err(error) => Err(stopped(Operation::Activate, doing, None, error).into()),
            Ok(_) => Ok(id),
        }
    }

    /// The key `id` in `format`, wrapped by `with`: the wrapped bytes, alone.
    #[allow(clippy::too_many_arguments)] // two calls, and what differs between them
    fn get_wrapped(
        &mut self,
        id: &Identifier,
        format: KeyFormatType,
        with: &Identifier,
        parameters: CryptographicParameters,
        doing: &str,
        needs: &str,
        right_size: impl Fn(usize) -> bool,
    ) -> Result<Vec<u8>, Error> {
        let specification = KeyWrappingSpecification {
            wrapping_method: WrappingMethod::Encrypt.into(),
            encryption_key_information: Some(KeyInformation {
                unique_identifier: with.clone(),
                cryptographic_parameters: Some(parameters),
            }),
            mac_signature_key_information: None,
            attribute_names: Vec::new(),
            // The key alone: without it, a structure of KMIP is what is wrapped.
            encoding_option: Some(EncodingOption::NoEncoding.into()),
        };
        let mut get = self.client.get(id).wrapped_with(specification);
        // INTEROP
        // Date:     2026-12-23
        // Server:   Cosmian KMS 5.30.0
        // Change:   the format of a symmetric key is not asked for: it is Raw, the
        //           default, and it is checked below. That of a private key is.
        // Reason:   it refuses a wrapped symmetric key with any Key Format Type in the
        //           Get, Raw too (Key Format Type Not Supported).
        // Standard: KMIP 2.1 section 4.26 (3.0 section 4.29), Default Key Format Type:
        //           Raw for a Symmetric Key, so that both requests ask for the same.
        // Tested:   the whole of tests/byok.rs, whose server refuses it too.
        if format != KeyFormatType::Raw {
            get = get.key_format(format);
        }
        let answer = get.send().map_err(|error| {
            let hint = match error {
                Error::Server {
                    reason: Some(reason),
                    ..
                } if reason == ResultReason::NotExtractable
                    && self.made.iter().any(|made| made.id == *id) =>
                {
                    Some(
                        "this KMS does not let the AES key that is used once leave it, not \
                         even wrapped, though it was created Extractable: your key has \
                         nothing to do with it (docs/byok.md)"
                            .into(),
                    )
                }
                _ => refusal(&error, needs),
            };
            Error::from(stopped(Operation::Get, doing, hint, error))
        })?;
        let wrong = |what: String| {
            let hint = format!("the key is not given: {needs} (docs/byok.md)");
            let error = Error::UnexpectedResponse(what);
            Error::from(stopped(Operation::Get, doing, Some(hint), error))
        };
        let Some(block) = answer.object.key_block() else {
            return Err(wrong("it has no Key Block".into()));
        };
        let (Some(KeyValue::Wrapped(bytes)), Some(how)) =
            (&block.key_value, &block.key_wrapping_data)
        else {
            return Err(wrong(
                "the KMS gave the key without wrapping it. It was erased from the memory of \
                 this program"
                    .into(),
            ));
        };
        // Of a key of HMAC wrapped in a structure the cloud would import the
        // structure, as a longer key, and say nothing.
        if how.wrapping_method != WrappingMethod::Encrypt
            || how
                .encoding_option
                .is_none_or(|option| option != EncodingOption::NoEncoding)
        {
            return Err(wrong(
                "the KMS does not say that it wrapped the key alone (Wrapping Method Encrypt, \
                 Encoding Option No Encoding)"
                    .into(),
            ));
        }
        // Wrapped with another, only the cloud would find out.
        let used = how.encryption_key_information.as_ref();
        if used.is_none_or(|used| !used.unique_identifier.is(&with.to_string())) {
            return Err(wrong(match used {
                Some(used) => format!(
                    "the KMS says that it wrapped it with the key {}, not with {}",
                    Quoted(&used.unique_identifier.to_string()),
                    Quoted(&with.to_string())
                ),
                None => "the KMS does not say with which key it wrapped it (Encryption Key \
                         Information)"
                    .into(),
            }));
        }
        if block.key_format_type != format {
            return Err(wrong(format!(
                "the key came in the format {}, not {}",
                block.key_format_type,
                format.name()
            )));
        }
        if !right_size(bytes.len()) {
            return Err(wrong(format!(
                "{} bytes are not a key of this length wrapped as it was asked",
                bytes.len()
            )));
        }
        Ok(bytes.to_vec())
    }

    /// Destroys what was made, whatever the result, and adds to it what is left.
    fn clean(self, result: Result<Vec<u8>, Error>) -> Result<Vec<u8>, Error> {
        let mut left = Vec::new();
        let mut why = None;
        for made in self.made.into_iter().rev() {
            let reason = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
            if let Err(error) = self.client.retire(made.id.clone(), reason).send() {
                left.push(Left {
                    object: Some(made.id),
                    name: Some(made.name),
                    object_type: made.object_type,
                    sure: true,
                    why: error.to_string(),
                });
                why.get_or_insert(error);
            }
        }
        let mut of = match (result, why) {
            (Err(Error::Interrupted(of)), _) => of,
            (Err(error), _) => return Err(error),
            (Ok(wrapped), None) => return Ok(wrapped),
            (Ok(_), Some(why)) => {
                let during = match why.cause() {
                    Error::Server {
                        sent: Some(sent), ..
                    } => sent.operation.and_then(|operation| operation.known()),
                    _ => None,
                };
                Box::new(stopped(
                    during.unwrap_or(Operation::Destroy),
                    "destroying what was made to wrap the key: the wrapped key is not given",
                    Some(
                        "the key was not touched. Destroy what was left, or have the KMS let this \
                         client Revoke and Destroy what it makes, and run it again"
                            .into(),
                    ),
                    why,
                ))
            }
        };
        of.left.extend(left);
        // Again, it would make another of each.
        of.may_repeat = of.left.is_empty();
        for left in &of.left {
            of.message += &match left.sure {
                true => format!("; {left} could not be destroyed and is still in the KMS"),
                false => format!("; the KMS may have made {left}, which is of no use: destroy it"),
            };
        }
        Err(Error::Interrupted(of))
    }
}

fn stopped(during: Operation, doing: &str, hint: Option<String>, error: Error) -> Interrupted {
    Interrupted {
        hint,
        ..Interrupted::new(during, format!("while {doing}"), error)
    }
}

/// What a refusal to wrap a key means, if the server's own reason does not say
/// it: `needs` is what the KMS has to do.
fn refusal(error: &Error, needs: &str) -> Option<String> {
    let Error::Server { reason, .. } = error else {
        return None;
    };
    Some(match reason.and_then(|reason| reason.known()) {
        Some(ResultReason::NotExtractable) => {
            "the key was made to never leave the KMS (Extractable is false), and wrapped is \
             leaving too. No client can take it to a cloud: make another key that is Extractable"
                .into()
        }
        Some(ResultReason::Sensitive) => {
            "KMIP lets a Sensitive key leave the KMS wrapped, and this KMS does not".into()
        }
        // What the library says of these is what there is to say.
        Some(
            ResultReason::WrongKeyLifecycleState
            | ResultReason::PermissionDenied
            | ResultReason::ItemNotFound
            | ResultReason::ObjectNotFound,
        ) => return None,
        _ => format!(
            "{needs}, and this one refused. There is no other way that does not put the key in \
             clear in this program, so the key is not given (docs/byok.md)"
        ),
    })
}

/// The key transfer blob of Azure: its specification has this JSON.
fn transfer_blob(kek_id: &str, ciphertext: &[u8]) -> Vec<u8> {
    format!(
        r#"{{
  "schema_version": "1.0.0",
  "header": {{
    "kid": "{kek_id}",
    "alg": "dir",
    "enc": "CKM_RSA_AES_KEY_WRAP"
  }},
  "ciphertext": "{}",
  "generator": "KMIPKit {}; a KMIP server"
}}
"#,
        base64url(ciphertext),
        env!("CARGO_PKG_VERSION")
    )
    .into_bytes()
}
