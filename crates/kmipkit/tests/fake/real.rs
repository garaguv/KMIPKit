//! The real cryptography of the fake server ([`super::FakeServer::computes`]):
//! what the tests of the PKCS#11 module need, because the programs they run
//! (OpenSSL, SSH, Java) check every signature.
//!
//! RSA and the NIST curves to sign, AES in CBC and GCM and ChaCha20-Poly1305 to encrypt. As in a
//! real server, the private key is used here and what a client gets is the
//! result. A signature with a curve is DER.

use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::objects::KeyBlock;
use kmipkit::protocol::operations::{
    Data, DecryptRequest, EncryptRequest, SignRequest, SignatureVerifyRequest,
};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, DigitalSignatureAlgorithm, HashingAlgorithm,
    KeyFormatType, PaddingMethod, RecommendedCurve, ResultReason,
};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::{MessageDigest, hash};
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::RsaPssSaltlen;
use openssl::symm::{self, Cipher, Crypter, Mode};

use super::{Failure, length_of};

fn failed(error: ErrorStack) -> Failure {
    (ResultReason::CryptographicFailure, error.to_string())
}

fn wrong(message: impl Into<String>) -> Failure {
    (ResultReason::InvalidField, message.into())
}

/// `length` random bits.
pub fn random_key(length: i32) -> Vec<u8> {
    let mut key = vec![0; length as usize / 8];
    openssl::rand::rand_bytes(&mut key).unwrap();
    key
}

/// A pair of the algorithm, length and curve that `attributes` say: the
/// private key in PKCS#8 and the public one in X.509.
pub fn key_pair(attributes: &[Attribute]) -> Result<(KeyBlock, KeyBlock), Failure> {
    let length = length_of(attributes);
    let mut algorithm = None;
    let mut curve = None;
    for attribute in attributes {
        match attribute {
            Attribute::CryptographicAlgorithm(of) => algorithm = of.known(),
            Attribute::CryptographicDomainParameters(of) => curve = of.recommended_curve,
            _ => {}
        }
    }
    let (key, algorithm, length) = match algorithm {
        Some(CryptographicAlgorithm::Rsa) => {
            let length = length.unwrap_or(2048);
            if !(1024..=8192).contains(&length) {
                return Err(wrong("not a length of RSA"));
            }
            let key = Rsa::generate(length as u32).map_err(failed)?;
            (
                PKey::from_rsa(key).map_err(failed)?,
                CryptographicAlgorithm::Rsa,
                length,
            )
        }
        Some(algorithm @ (CryptographicAlgorithm::Ec | CryptographicAlgorithm::Ecdsa)) => {
            let (curve, length) = match (curve.and_then(|of| of.known()), length) {
                (Some(RecommendedCurve::P256), _) | (None, Some(256)) => {
                    (Nid::X9_62_PRIME256V1, 256)
                }
                (Some(RecommendedCurve::P384), _) | (None, Some(384)) => (Nid::SECP384R1, 384),
                (Some(RecommendedCurve::P521), _) | (None, Some(521)) => (Nid::SECP521R1, 521),
                _ => return Err(wrong("not a curve of this server")),
            };
            let group = EcGroup::from_curve_name(curve).map_err(failed)?;
            let key = EcKey::generate(&group).map_err(failed)?;
            (PKey::from_ec_key(key).map_err(failed)?, algorithm, length)
        }
        _ => return Err(wrong("not an algorithm of this server")),
    };
    let block = |format: KeyFormatType, bytes: Vec<u8>| {
        KeyBlock::new(format, bytes)
            .cryptographic_algorithm(algorithm)
            .cryptographic_length(length)
    };
    Ok((
        block(
            KeyFormatType::Pkcs8,
            key.private_key_to_pkcs8().map_err(failed)?,
        ),
        block(
            KeyFormatType::X509,
            key.public_key_to_der().map_err(failed)?,
        ),
    ))
}

fn digest_of(parameters: &CryptographicParameters) -> Result<MessageDigest, Failure> {
    digest_named(parameters.hashing_algorithm.and_then(|of| of.known()))
}

fn digest_named(algorithm: Option<HashingAlgorithm>) -> Result<MessageDigest, Failure> {
    match algorithm {
        Some(HashingAlgorithm::Sha1) => Ok(MessageDigest::sha1()),
        Some(HashingAlgorithm::Sha224) => Ok(MessageDigest::sha224()),
        Some(HashingAlgorithm::Sha256) => Ok(MessageDigest::sha256()),
        Some(HashingAlgorithm::Sha384) => Ok(MessageDigest::sha384()),
        Some(HashingAlgorithm::Sha512) => Ok(MessageDigest::sha512()),
        _ => Err(wrong("the Hashing Algorithm is missing")),
    }
}

/// The signature of the *Data*, or of the *Digested Data*, with the key `der`.
/// With `hashes_again`, of the hash of the *Digested Data*, as Utimaco ESKM
/// 8.54.9 does.
pub fn sign(der: &[u8], request: &SignRequest, hashes_again: bool) -> Result<Vec<u8>, Failure> {
    let parameters = request.cryptographic_parameters.clone().unwrap_or_default();
    let key = PKey::private_key_from_der(der).map_err(failed)?;
    let digest = digest_of(&parameters)?;
    let hashed = hashed(digest, &request.data, &request.digested_data, hashes_again)?;
    let mut context = PkeyCtx::new(&key).map_err(failed)?;
    context.sign_init().map_err(failed)?;
    scheme(&mut context, key.rsa().is_ok(), digest, &parameters)?;
    let mut signature = Vec::new();
    context
        .sign_to_vec(&hashed, &mut signature)
        .map_err(failed)?;
    Ok(signature)
}

/// The length of the salt when a signature is verified and the request does not
/// say it: any, for OpenSSL. KMIP's default, "the block size of the Mask
/// Generator Hashing Algorithm" (KMIP 2.1 §4.16), is read in more than one way.
pub const ANY_SALT: Option<i32> = Some(-2);

/// Whether the signature is of the *Data*, or of the *Digested Data*, with the
/// public key `der`.
pub fn verify(der: &[u8], request: &SignatureVerifyRequest) -> Result<bool, Failure> {
    let mut parameters = request.cryptographic_parameters.clone().unwrap_or_default();
    parameters.salt_length = parameters.salt_length.or(ANY_SALT);
    let key = PKey::public_key_from_der(der).map_err(failed)?;
    let digest = digest_of(&parameters)?;
    let hashed = hashed(digest, &request.data, &request.digested_data, false)?;
    let Some(signature) = &request.signature_data else {
        return Err(wrong("the Signature Data is missing"));
    };
    let mut context = PkeyCtx::new(&key).map_err(failed)?;
    context.verify_init().map_err(failed)?;
    scheme(&mut context, key.rsa().is_ok(), digest, &parameters)?;
    // What is not a signature at all is an error for OpenSSL.
    Ok(context.verify(&hashed, signature).unwrap_or(false))
}

fn hashed(
    digest: MessageDigest,
    data: &Option<Data>,
    digested: &Option<Vec<u8>>,
    hashes_again: bool,
) -> Result<Vec<u8>, Failure> {
    match (data, digested) {
        (Some(Data::Bytes(data)), None) => Ok(hash(digest, data).map_err(failed)?.to_vec()),
        (None, Some(data)) if hashes_again => Ok(hash(digest, data).map_err(failed)?.to_vec()),
        (None, Some(hashed)) => Ok(hashed.clone()),
        _ => Err(wrong("the Data or the Digested Data, and one of them")),
    }
}

/// Says to OpenSSL the signature scheme of the *Cryptographic Parameters*.
fn scheme<T>(
    context: &mut PkeyCtx<T>,
    rsa: bool,
    digest: MessageDigest,
    parameters: &CryptographicParameters,
) -> Result<(), Failure> {
    if rsa {
        let pss = match parameters.padding_method.and_then(|of| of.known()) {
            Some(PaddingMethod::Pss) => true,
            Some(PaddingMethod::Pkcs1V1_5) => false,
            _ => return Err(wrong("the Padding Method is missing")),
        };
        let named = parameters
            .digital_signature_algorithm
            .and_then(|of| of.known());
        // As Utimaco ESKM 8.54.9, which takes PSS only by its parts.
        if named == Some(DigitalSignatureAlgorithm::RsassaPss) {
            return Err(wrong("NOT_SUPPORTED"));
        }
        if pss && named.is_some() {
            return Err(wrong("two signature schemes"));
        }
        // The digest first: PSS without one starts from SHA-1, which a strict
        // FIPS provider refuses.
        context
            .set_signature_md(openssl::md::Md::from_nid(digest.type_()).expect("a digest"))
            .map_err(failed)?;
        context
            .set_rsa_padding(if pss {
                Padding::PKCS1_PSS
            } else {
                Padding::PKCS1
            })
            .map_err(failed)?;
        if pss {
            // Not those of the data: SHA-1, and a salt as long as the block of
            // the mask's hash, if they are not said (KMIP 2.1 §4.16).
            let mask = match parameters.mask_generator_hashing_algorithm {
                Some(mask) => digest_named(mask.known())?,
                None => MessageDigest::sha1(),
            };
            let salt = parameters.salt_length.unwrap_or(mask.block_size() as i32);
            context
                .set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt))
                .map_err(failed)?;
            context
                .set_rsa_mgf1_md(openssl::md::Md::from_nid(mask.type_()).expect("a digest"))
                .map_err(failed)?;
        }
    }
    Ok(())
}

/// The cipher, and whether it authenticates (GCM or Poly1305), if the key, the IV and the *Tag Length*
/// are of the lengths it takes: OpenSSL's binding panics with some that are not.
fn cipher(
    algorithm: Option<CryptographicAlgorithm>,
    key: &[u8],
    iv: &[u8],
    parameters: &CryptographicParameters,
) -> Result<(Cipher, bool), Failure> {
    if algorithm == Some(CryptographicAlgorithm::ChaCha20Poly1305) {
        let aead = parameters.block_cipher_mode == Some(BlockCipherMode::Aead.into());
        return match (key.len(), iv.len(), parameters.tag_length) {
            (32, 12, Some(16)) if aead => Ok((Cipher::chacha20_poly1305(), true)),
            _ => Err(wrong(
                "not a key, an IV or a Tag Length of ChaCha20-Poly1305",
            )),
        };
    }
    // By its name: a key of 3DES is as long as one of AES-192.
    if algorithm != Some(CryptographicAlgorithm::Aes) {
        return Err((
            ResultReason::UnsupportedCryptographicParameters,
            "this server encrypts with AES and ChaCha20-Poly1305 alone".into(),
        ));
    }
    let gcm = match parameters.block_cipher_mode.and_then(|of| of.known()) {
        Some(BlockCipherMode::Gcm) => true,
        Some(BlockCipherMode::Cbc) => false,
        _ => return Err(wrong("not a mode of this server")),
    };
    match (gcm, iv.len(), parameters.tag_length) {
        (false, 16, _) | (true, 1..=128, Some(4 | 8 | 12..=16)) => {}
        (false, ..) => return Err(wrong("CBC takes an IV of 16 bytes")),
        (true, ..) => return Err(wrong("not an IV or a Tag Length of GCM")),
    }
    Ok((
        match (key.len(), gcm) {
            (16, true) => Cipher::aes_128_gcm(),
            (24, true) => Cipher::aes_192_gcm(),
            (32, true) => Cipher::aes_256_gcm(),
            (16, false) => Cipher::aes_128_cbc(),
            (24, false) => Cipher::aes_192_cbc(),
            (32, false) => Cipher::aes_256_cbc(),
            _ => return Err(wrong("not a length of AES")),
        },
        gcm,
    ))
}

fn cbc(
    (cipher, mode): (Cipher, Mode),
    key: &[u8],
    iv: &[u8],
    parameters: &CryptographicParameters,
    data: &[u8],
) -> Result<Vec<u8>, Failure> {
    let mut crypter = Crypter::new(cipher, mode, key, Some(iv)).map_err(failed)?;
    crypter.pad(match parameters.padding_method.and_then(|of| of.known()) {
        Some(PaddingMethod::Pkcs5) => true,
        Some(PaddingMethod::None) => false,
        // Some servers pad then and some do not: KMIP gives no default.
        _ => return Err(wrong("CBC needs a Padding Method: None or PKCS5")),
    });
    let mut out = vec![0; data.len() + cipher.block_size()];
    let mut length = crypter.update(data, &mut out).map_err(failed)?;
    length += crypter.finalize(&mut out[length..]).map_err(failed)?;
    out.truncate(length);
    Ok(out)
}

fn bytes(data: Option<&Data>) -> Result<&[u8], Failure> {
    match data {
        Some(Data::Bytes(data)) => Ok(data),
        _ => Err(wrong("the Data is missing")),
    }
}

/// An IV of GCM.
// shortcut: of 12 bytes also for CBC, which then refuses it; when a test
// encrypts with CBC and no IV.
pub fn random_iv() -> Vec<u8> {
    random_key(96)
}

/// The ciphertext and, with GCM, its tag.
pub fn encrypt(
    algorithm: Option<CryptographicAlgorithm>,
    key: &[u8],
    request: &EncryptRequest,
) -> Result<(Vec<u8>, Option<Vec<u8>>), Failure> {
    let parameters = request.cryptographic_parameters.clone().unwrap_or_default();
    let iv = request.iv_counter_nonce.as_deref();
    let iv = iv.ok_or_else(|| wrong("the IV is missing"))?;
    let (cipher, gcm) = cipher(algorithm, key, iv, &parameters)?;
    let data = bytes(request.data.as_ref())?;
    if !gcm {
        let data = cbc((cipher, Mode::Encrypt), key, iv, &parameters, data)?;
        return Ok((data, None));
    }
    let additional = request
        .authenticated_encryption_additional_data
        .as_deref()
        .unwrap_or_default();
    let mut tag = vec![0; parameters.tag_length.unwrap_or_default() as usize];
    let data =
        symm::encrypt_aead(cipher, key, Some(iv), additional, data, &mut tag).map_err(failed)?;
    Ok((data, Some(tag)))
}

/// The plaintext.
pub fn decrypt(
    algorithm: Option<CryptographicAlgorithm>,
    key: &[u8],
    request: &DecryptRequest,
) -> Result<Vec<u8>, Failure> {
    let parameters = request.cryptographic_parameters.clone().unwrap_or_default();
    let iv = request.iv_counter_nonce.as_deref().unwrap_or_default();
    let (cipher, gcm) = cipher(algorithm, key, iv, &parameters)?;
    let data = bytes(request.data.as_ref())?;
    if !gcm {
        return cbc((cipher, Mode::Decrypt), key, iv, &parameters, data);
    }
    let additional = request
        .authenticated_encryption_additional_data
        .as_deref()
        .unwrap_or_default();
    let tag = request.authenticated_encryption_tag.as_deref();
    symm::decrypt_aead(
        cipher,
        key,
        Some(iv),
        additional,
        data,
        tag.unwrap_or_default(),
    )
    .map_err(failed)
}
