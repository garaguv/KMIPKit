//! Get with a *Key Wrapping Specification*, for real: the key encrypted with
//! an RSA public key (RSA-OAEP) or with an AES key (RFC 3394 and RFC 5649),
//! alone or in its *Key Value*, as KMIP 2.1 §7.18 says. The wrapping key has
//! to be Active, be for *Wrap Key*, and have the parameters of the request
//! among its *Cryptographic Parameters*.
//!
//! [`FakeServer::wraps`] makes it a server that does it badly.

use std::sync::LazyLock;

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::{KeyValue, KeyWrappingData};
use kmipkit::protocol::operations::KeyWrappingSpecification;
use kmipkit::spec::{
    BlockCipherMode, CryptographicUsageMask, EncodingOption, HashingAlgorithm, PaddingMethod,
    WrappingMethod,
};
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Private};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};

use super::jose::{md, refused};
use super::*;

/// How the server wraps a key it is asked for wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wraps {
    /// As it is asked.
    Well,
    /// It gives the key in clear.
    InClear,
    /// It does not say that the key is wrapped alone.
    WithoutEncodingOption,
    /// It says so, and wraps the *Key Value* structure.
    InStructure,
    /// With another key than the one it was asked for, which it says.
    WithAnotherKey,
    /// Without padding, whatever it was asked for, which it says.
    AnotherWay,
    /// Well, and it says that it was with RSA.
    SaysRsa,
    /// Well, and it says with which key as a *Reference* (KMIP 3.0).
    SaysReference,
    /// Only with an AES key: it refuses an RSA one, as ESKM 8.54.9 does.
    OnlyWithAes,
}

impl FakeServer {
    /// `object`, wrapped as `asked`.
    pub(super) fn wrapped(
        &self,
        id: &str,
        mut object: ManagedObject,
        asked: KeyWrappingSpecification,
        version: Version,
    ) -> Result<ManagedObject, Failure> {
        let stored = self.object(id)?;
        if stored
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, Attribute::Extractable(false)))
        {
            return Err((
                ResultReason::NotExtractable,
                format!("{id} is not extractable"),
            ));
        }
        if self.wraps == Wraps::InClear {
            return Ok(object);
        }
        let field = |why: &str| (ResultReason::InvalidField, why.to_string());
        let with = asked
            .encryption_key_information
            .clone()
            .filter(|_| asked.wrapping_method == WrappingMethod::Encrypt)
            .ok_or_else(|| field("this server only encrypts"))?;
        let wrapping_id = with.unique_identifier.to_string();
        let key = self.usable(&wrapping_id, CryptographicUsageMask::WRAP_KEY)?;
        let wrapping = self.object(&wrapping_id)?;
        let mut its = wrapping
            .attributes
            .iter()
            .filter_map(|attribute| match attribute {
                Attribute::CryptographicParameters(parameters) => Some(parameters),
                _ => None,
            });
        let parameters = match with.cryptographic_parameters {
            Some(asked) if its.any(|its| *its == asked) => asked,
            Some(_) => {
                return Err((
                    ResultReason::BadCryptographicParameters,
                    format!("{wrapping_id} does not have those Cryptographic Parameters"),
                ));
            }
            None => its.next().cloned().unwrap_or_default(),
        };
        let alone = asked.encoding_option == Some(EncodingOption::NoEncoding.into());
        let plain = if alone && self.wraps != Wraps::InStructure {
            object.key_bytes().map(<[u8]>::to_vec)
        } else {
            let tree = object.encode(version).map_err(invalid)?;
            tree.child(Tag::KeyBlock)
                .and_then(|block| block.child(Tag::KeyValue))
                .map(|value| ttlv::encode(value).expect("encodable"))
        };
        let plain = plain.ok_or_else(|| field("this object has no key"))?;
        let bytes = match wrapping.object {
            ManagedObject::PublicKey(_) if self.wraps == Wraps::OnlyWithAes => {
                return Err((ResultReason::CryptographicFailure, "CRYPTO".into()));
            }
            ManagedObject::PublicKey(_) => with_rsa(&key, &parameters, &plain)?,
            _ if self.wraps == Wraps::AnotherWay => {
                with_aes(&key, &CryptographicParameters::aes_key_wrap(false), &plain)?
            }
            _ => with_aes(&key, &parameters, &plain)?,
        };
        let block = match &mut object {
            ManagedObject::SymmetricKey(block)
            | ManagedObject::PrivateKey(block)
            | ManagedObject::PublicKey(block) => block,
            ManagedObject::SecretData(secret) => &mut secret.key_block,
            _ => return Err(field("this server only wraps keys")),
        };
        block.key_value = Some(KeyValue::Wrapped(Secret::new(bytes)));
        let mut with = asked.encryption_key_information;
        if let (Wraps::WithAnotherKey, Some(with)) = (self.wraps, &mut with) {
            // As long as nobody would write it.
            with.unique_identifier = format!("another-{}", "k".repeat(200)).into();
        }
        if let (Wraps::AnotherWay, Some(with)) = (self.wraps, &mut with) {
            let how = CryptographicParameters::aes_key_wrap(false);
            with.cryptographic_parameters = Some(how);
        }
        if let (Wraps::SaysRsa, Some(with)) = (self.wraps, &mut with) {
            let rsa = CryptographicAlgorithm::Rsa;
            with.cryptographic_parameters =
                Some(CryptographicParameters::new().cryptographic_algorithm(rsa));
        }
        if let (Wraps::SaysReference, Some(with)) = (self.wraps, &mut with) {
            with.unique_identifier = Identifier::Reference(wrapping_id);
        }
        block.key_wrapping_data = Some(KeyWrappingData::new(asked.wrapping_method).with(|made| {
            made.encryption_key_information = with;
            made.encoding_option = asked
                .encoding_option
                .filter(|_| self.wraps != Wraps::WithoutEncodingOption);
        }));
        Ok(object)
    }

    /// Whether `cloud` (`aws`, `azure` or `google`) opens what it imports,
    /// `wrapped`, and finds the key `id` in it.
    pub fn cloud_opens(&self, cloud: &str, id: &str, wrapped: &[u8]) -> bool {
        let object = &self.objects[id].object;
        let azure = cloud == "azure";
        let direct = !azure && matches!(object, ManagedObject::SymmetricKey(_));
        let opened = if azure {
            unwrap_as_cloud(true, false, &ciphertext(wrapped))
        } else {
            unwrap_as_cloud(false, direct, wrapped)
        };
        Some(opened.as_slice()) == object.key_bytes()
    }
}

/// The ciphertext of a key transfer blob of Azure.
pub fn ciphertext(blob: &[u8]) -> Vec<u8> {
    let blob = std::str::from_utf8(blob).unwrap();
    let (_, rest) = blob.split_once(r#""ciphertext": ""#).unwrap();
    let (text, _) = rest.split_once('"').unwrap();
    let standard = text.replace('-', "+").replace('_', "/");
    let padding = "=".repeat((4 - text.len() % 4) % 4);
    openssl::base64::decode_block(&format!("{standard}{padding}")).unwrap()
}

pub(super) fn with_rsa(
    public: &[u8],
    asked: &CryptographicParameters,
    plain: &[u8],
) -> Result<Vec<u8>, Failure> {
    let hash = asked.hashing_algorithm.and_then(|hash| hash.known());
    let mask = asked.mask_generator_hashing_algorithm;
    // KMIP 2.1 §4.16: without a mask hash, it is SHA-1.
    let mask = mask.map_or(Some(HashingAlgorithm::Sha1), |hash| hash.known());
    let (Some(PaddingMethod::Oaep), Some(hash), Some(mask)) = (
        asked.padding_method.and_then(|padding| padding.known()),
        hash,
        mask,
    ) else {
        return Err(refused("only RSA-OAEP, with its hash"));
    };
    let wrap = || -> Result<Vec<u8>, ErrorStack> {
        // A server gives its public keys in X.509 or in PKCS#1, as Cosmian does.
        let key = PKey::public_key_from_der(public)
            .or_else(|_| PKey::from_rsa(Rsa::public_key_from_der_pkcs1(public)?))?;
        let mut context = PkeyCtx::new(&key)?;
        context.encrypt_init()?;
        context.set_rsa_padding(Padding::PKCS1_OAEP)?;
        context.set_rsa_oaep_md(md(hash))?;
        context.set_rsa_mgf1_md(md(mask))?;
        let mut wrapped = Vec::new();
        context.encrypt_to_vec(plain, &mut wrapped)?;
        Ok(wrapped)
    };
    wrap().map_err(refused)
}

fn with_aes(key: &[u8], asked: &CryptographicParameters, plain: &[u8]) -> Result<Vec<u8>, Failure> {
    let mode = asked.block_cipher_mode.and_then(|mode| mode.known());
    let cipher = match (key.len(), mode) {
        (16, Some(BlockCipherMode::NISTKeyWrap)) => Cipher::aes_128_wrap(),
        (24, Some(BlockCipherMode::NISTKeyWrap)) => Cipher::aes_192_wrap(),
        (32, Some(BlockCipherMode::NISTKeyWrap)) => Cipher::aes_256_wrap(),
        (16, Some(BlockCipherMode::AESKeyWrapPadding)) => Cipher::aes_128_wrap_pad(),
        (24, Some(BlockCipherMode::AESKeyWrapPadding)) => Cipher::aes_192_wrap_pad(),
        (32, Some(BlockCipherMode::AESKeyWrapPadding)) => Cipher::aes_256_wrap_pad(),
        _ => return Err(refused("only AES Key Wrap, with padding or without")),
    };
    let wrap = || -> Result<Vec<u8>, ErrorStack> {
        let mut context = CipherCtx::new()?;
        context.encrypt_init(Some(cipher), Some(key), None)?;
        let mut wrapped = Vec::new();
        context.cipher_update_vec(plain, &mut wrapped)?;
        context.cipher_final_vec(&mut wrapped)?;
        Ok(wrapped)
    };
    wrap().map_err(refused)
}

/// The key pair of the cloud: it gives the public key, and opens with the
/// private one what comes.
pub static CLOUD_KEY: LazyLock<PKey<Private>> =
    LazyLock::new(|| PKey::from_rsa(Rsa::generate(3072).unwrap()).unwrap());

/// Opens what a cloud imports, as the cloud does: `sha1` or not is the hash
/// of RSA-OAEP, and `direct` whether the key is wrapped with RSA alone.
pub fn unwrap_as_cloud(sha1: bool, direct: bool, wrapped: &[u8]) -> Vec<u8> {
    let private = &*CLOUD_KEY;
    let hash = if sha1 {
        HashingAlgorithm::Sha1
    } else {
        HashingAlgorithm::Sha256
    };
    let (rsa, rest) = wrapped.split_at(private.size());
    let mut context = PkeyCtx::new(private).unwrap();
    context.decrypt_init().unwrap();
    context.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
    context.set_rsa_oaep_md(md(hash)).unwrap();
    context.set_rsa_mgf1_md(md(hash)).unwrap();
    let mut key = Vec::new();
    context.decrypt_to_vec(rsa, &mut key).unwrap();
    if direct {
        assert!(rest.is_empty());
        return key;
    }
    assert_eq!(key.len(), 32);
    let mut context = CipherCtx::new().unwrap();
    context
        .decrypt_init(Some(Cipher::aes_256_wrap_pad()), Some(&key), None)
        .unwrap();
    let mut target = Vec::new();
    context.cipher_update_vec(rest, &mut target).unwrap();
    context.cipher_final_vec(&mut target).unwrap();
    target
}
