//! Cryptography done on this side with OpenSSL, to compare with what the
//! server computes: a round trip through the server alone does not show that
//! both ends mean the same algorithm.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::{fs, io};

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, BigNumContext};
use openssl::dsa::Dsa;
use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::encrypt::{Decrypter, Encrypter};
use openssl::error::ErrorStack;
use openssl::hash::{MessageDigest, hash};
use openssl::md::Md;
use openssl::nid::Nid;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use openssl::symm::{Cipher, Crypter, Mode};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509Name, X509Req};

use kmipkit::spec::HashingAlgorithm;

use crate::harness::{Checked, Fail, Session};

/// Turns an OpenSSL failure on this side into the failure of the check.
pub fn ok<T>(result: Result<T, ErrorStack>) -> Checked<T> {
    result.map_err(|error| Fail::wrong(format!("the local OpenSSL computation failed: {error}")))
}

/// The OpenSSL digest for a KMIP hashing algorithm, if this OpenSSL has it.
pub fn digest(algorithm: HashingAlgorithm) -> Option<MessageDigest> {
    let name = match algorithm {
        HashingAlgorithm::Md5 => "MD5",
        HashingAlgorithm::Sha1 => "SHA1",
        HashingAlgorithm::Sha224 => "SHA224",
        HashingAlgorithm::Sha256 => "SHA256",
        HashingAlgorithm::Sha384 => "SHA384",
        HashingAlgorithm::Sha512 => "SHA512",
        HashingAlgorithm::Sha512_224 => "SHA512-224",
        HashingAlgorithm::Sha512_256 => "SHA512-256",
        HashingAlgorithm::Sha3_224 => "SHA3-224",
        HashingAlgorithm::Sha3_256 => "SHA3-256",
        HashingAlgorithm::Sha3_384 => "SHA3-384",
        HashingAlgorithm::Sha3_512 => "SHA3-512",
        HashingAlgorithm::Ripemd160 => "RIPEMD160",
        _ => return None,
    };
    MessageDigest::from_name(name)
}

/// The digest of `data`.
pub fn hashed(algorithm: HashingAlgorithm, data: &[u8]) -> Option<Vec<u8>> {
    hash(digest(algorithm)?, data).ok().map(|d| d.to_vec())
}

/// HMAC of `data`.
pub fn hmac(algorithm: HashingAlgorithm, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let key = PKey::hmac(key).ok()?;
    let mut signer = Signer::new(digest(algorithm)?, &key).ok()?;
    signer.update(data).ok()?;
    signer.sign_to_vec().ok()
}

/// AES-CMAC of `data`.
pub fn cmac(key: &[u8], data: &[u8]) -> Result<Vec<u8>, ErrorStack> {
    let cipher = match key.len() {
        16 => Cipher::aes_128_cbc(),
        24 => Cipher::aes_192_cbc(),
        _ => Cipher::aes_256_cbc(),
    };
    let key = PKey::cmac(&cipher, key)?;
    let mut signer = Signer::new_without_digest(&key)?;
    signer.update(data)?;
    signer.sign_to_vec()
}

/// Encrypts or decrypts with a cipher that has no tag. `padding` is PKCS#5.
pub fn crypt(
    cipher: Cipher,
    mode: Mode,
    key: &[u8],
    iv: Option<&[u8]>,
    data: &[u8],
    padding: bool,
) -> Result<Vec<u8>, ErrorStack> {
    let mut crypter = Crypter::new(cipher, mode, key, iv)?;
    crypter.pad(padding);
    let mut out = vec![0; data.len() + cipher.block_size() + 16];
    let mut written = crypter.update(data, &mut out)?;
    written += crypter.finalize(&mut out[written..])?;
    out.truncate(written);
    Ok(out)
}

/// Decrypts with an AEAD cipher; fails if the tag does not match.
pub fn open(
    cipher: Cipher,
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, ErrorStack> {
    if is_ccm(cipher) {
        return ccm(
            cipher,
            false,
            key,
            iv,
            aad,
            ciphertext,
            tag.len(),
            Some(tag),
        )
        .map(|(plaintext, _)| plaintext);
    }
    openssl::symm::decrypt_aead(cipher, key, Some(iv), aad, ciphertext, tag)
}

/// Encrypts with an AEAD cipher; returns the ciphertext and a 16-byte tag.
pub fn seal(
    cipher: Cipher,
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), ErrorStack> {
    if is_ccm(cipher) {
        return ccm(cipher, true, key, iv, aad, plaintext, 16, None);
    }
    let mut tag = vec![0; 16];
    let ciphertext = openssl::symm::encrypt_aead(cipher, key, Some(iv), aad, plaintext, &mut tag)?;
    Ok((ciphertext, tag))
}

/// Whether the cipher is one of AES-CCM.
fn is_ccm(cipher: Cipher) -> bool {
    [Nid::AES_128_CCM, Nid::AES_192_CCM, Nid::AES_256_CCM].contains(&cipher.nid())
}

/// AES-CCM (NIST SP 800-38C), which OpenSSL takes in an order of its own:
/// the lengths of the nonce and of the tag (and, to decrypt, the tag itself)
/// before the key, then the length of the data. `openssl::symm`'s AEAD
/// functions set the tag's length after the key, which OpenSSL refuses for
/// any length but its default of 12 bytes.
#[allow(clippy::too_many_arguments)]
fn ccm(
    cipher: Cipher,
    encrypt: bool,
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: &[u8],
    tag_length: usize,
    tag: Option<&[u8]>,
) -> Result<(Vec<u8>, Vec<u8>), ErrorStack> {
    use openssl::cipher::Cipher as Evp;
    use openssl::cipher_ctx::CipherCtx;
    let evp = Evp::from_nid(cipher.nid()).ok_or_else(ErrorStack::get)?;
    let mut context = CipherCtx::new()?;
    if encrypt {
        context.encrypt_init(Some(evp), None, None)?;
    } else {
        context.decrypt_init(Some(evp), None, None)?;
    }
    context.set_iv_length(nonce.len())?;
    match tag {
        Some(tag) => context.set_tag(tag)?,
        None => context.set_tag_length(tag_length)?,
    }
    if encrypt {
        context.encrypt_init(None, Some(key), Some(nonce))?;
    } else {
        context.decrypt_init(None, Some(key), Some(nonce))?;
    }
    context.set_data_len(input.len())?;
    let mut out = Vec::new();
    if !aad.is_empty() {
        context.cipher_update(aad, None)?;
    }
    context.cipher_update_vec(input, &mut out)?;
    context.cipher_final_vec(&mut out)?;
    let mut computed = vec![0; tag_length];
    if encrypt {
        context.tag(&mut computed)?;
    }
    Ok((out, computed))
}

/// The AES-GCM cipher for a key of this length.
pub fn aes_gcm(key: &[u8]) -> Cipher {
    match key.len() {
        16 => Cipher::aes_128_gcm(),
        24 => Cipher::aes_192_gcm(),
        _ => Cipher::aes_256_gcm(),
    }
}

/// Unwraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649).
pub fn aes_unwrap(kek: &[u8], wrapped: &[u8], padded: bool) -> Result<Vec<u8>, ErrorStack> {
    use openssl::cipher::Cipher as C;
    use openssl::cipher_ctx::CipherCtx;
    let cipher = match (kek.len(), padded) {
        (16, false) => C::aes_128_wrap(),
        (24, false) => C::aes_192_wrap(),
        (_, false) => C::aes_256_wrap(),
        (16, true) => C::aes_128_wrap_pad(),
        (24, true) => C::aes_192_wrap_pad(),
        (_, true) => C::aes_256_wrap_pad(),
    };
    let mut ctx = CipherCtx::new()?;
    ctx.decrypt_init(Some(cipher), Some(kek), None)?;
    let mut out = Vec::new();
    ctx.cipher_update_vec(wrapped, &mut out)?;
    ctx.cipher_final_vec(&mut out)?;
    Ok(out)
}

/// Wraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649).
pub fn aes_wrap(kek: &[u8], key: &[u8], padded: bool) -> Result<Vec<u8>, ErrorStack> {
    use openssl::cipher::Cipher as C;
    use openssl::cipher_ctx::CipherCtx;
    let cipher = match (kek.len(), padded) {
        (16, false) => C::aes_128_wrap(),
        (24, false) => C::aes_192_wrap(),
        (_, false) => C::aes_256_wrap(),
        (16, true) => C::aes_128_wrap_pad(),
        (24, true) => C::aes_192_wrap_pad(),
        (_, true) => C::aes_256_wrap_pad(),
    };
    let mut ctx = CipherCtx::new()?;
    ctx.encrypt_init(Some(cipher), Some(kek), None)?;
    let mut out = Vec::new();
    ctx.cipher_update_vec(key, &mut out)?;
    ctx.cipher_final_vec(&mut out)?;
    Ok(out)
}

/// PBKDF2 with HMAC.
pub fn pbkdf2(
    algorithm: HashingAlgorithm,
    password: &[u8],
    salt: &[u8],
    iterations: usize,
    length: usize,
) -> Option<Vec<u8>> {
    let mut out = vec![0; length];
    openssl::pkcs5::pbkdf2_hmac(password, salt, iterations, digest(algorithm)?, &mut out).ok()?;
    Some(out)
}

/// HKDF (extract and expand).
pub fn hkdf(
    algorithm: HashingAlgorithm,
    key: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Vec<u8>, ErrorStack> {
    let md = match algorithm {
        HashingAlgorithm::Sha1 => Md::sha1(),
        HashingAlgorithm::Sha384 => Md::sha384(),
        HashingAlgorithm::Sha512 => Md::sha512(),
        _ => Md::sha256(),
    };
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(md)?;
    ctx.set_hkdf_key(key)?;
    if !salt.is_empty() {
        ctx.set_hkdf_salt(salt)?;
    }
    if !info.is_empty() {
        ctx.add_hkdf_info(info)?;
    }
    let mut out = vec![0; length];
    ctx.derive(Some(&mut out))?;
    Ok(out)
}

/// An RSA key pair made once for the whole run.
pub fn rsa() -> &'static PKey<Private> {
    static KEY: OnceLock<PKey<Private>> = OnceLock::new();
    KEY.get_or_init(|| {
        PKey::from_rsa(Rsa::generate(2048).expect("an RSA key")).expect("an RSA key")
    })
}

/// An elliptic curve key pair made once for the whole run.
pub fn ec(curve: Nid) -> &'static PKey<Private> {
    static P256: OnceLock<PKey<Private>> = OnceLock::new();
    static P384: OnceLock<PKey<Private>> = OnceLock::new();
    static P521: OnceLock<PKey<Private>> = OnceLock::new();
    static K256: OnceLock<PKey<Private>> = OnceLock::new();
    let cell = match curve {
        Nid::X9_62_PRIME256V1 => &P256,
        Nid::SECP384R1 => &P384,
        Nid::SECP521R1 => &P521,
        _ => &K256,
    };
    cell.get_or_init(|| {
        let group = EcGroup::from_curve_name(curve).expect("a named curve");
        PKey::from_ec_key(EcKey::generate(&group).expect("an EC key")).expect("an EC key")
    })
}

/// A DSA key pair made once for the whole run.
pub fn dsa() -> &'static Dsa<Private> {
    static KEY: OnceLock<Dsa<Private>> = OnceLock::new();
    KEY.get_or_init(|| Dsa::generate(2048).expect("a DSA key"))
}

/// The uncompressed point of an EC public key.
pub fn ec_point(key: &PKey<Private>) -> Result<Vec<u8>, ErrorStack> {
    let ec = key.ec_key()?;
    let mut ctx = BigNumContext::new()?;
    ec.public_key()
        .to_bytes(ec.group(), PointConversionForm::UNCOMPRESSED, &mut ctx)
}

/// An EC public key from its curve and point.
pub fn ec_public(curve: Nid, point: &[u8]) -> Result<PKey<Public>, ErrorStack> {
    let group = EcGroup::from_curve_name(curve)?;
    let mut ctx = BigNumContext::new()?;
    let point = openssl::ec::EcPoint::from_bytes(&group, point, &mut ctx)?;
    PKey::from_ec_key(EcKey::from_public_key(&group, &point)?)
}

/// An RSA public key from its modulus and exponent.
pub fn rsa_public(modulus: &[u8], exponent: &[u8]) -> Result<PKey<Public>, ErrorStack> {
    let n = BigNum::from_slice(modulus)?;
    let e = BigNum::from_slice(exponent)?;
    PKey::from_rsa(Rsa::from_public_components(n, e)?)
}

/// How an RSA signature is padded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaScheme {
    Pkcs1,
    /// With the hash of the message in the mask.
    Pss,
    /// With this hash in the mask.
    PssMasked(HashingAlgorithm),
}

/// The hash of the mask, if it is said.
fn mask_of(scheme: RsaScheme) -> Option<MessageDigest> {
    match scheme {
        RsaScheme::PssMasked(mask) => digest(mask),
        _ => None,
    }
}

/// Verifies a signature over `data` hashed with `algorithm`. For ECDSA the
/// signature is DER; for EdDSA `algorithm` is `None`.
pub fn verify<T: openssl::pkey::HasPublic>(
    key: &PKey<T>,
    algorithm: Option<HashingAlgorithm>,
    scheme: Option<RsaScheme>,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, ErrorStack> {
    let mut verifier = match algorithm.and_then(digest) {
        Some(md) => Verifier::new(md, key)?,
        None => Verifier::new_without_digest(key)?,
    };
    if let Some(scheme) = scheme {
        match scheme {
            RsaScheme::Pkcs1 => verifier.set_rsa_padding(Padding::PKCS1)?,
            RsaScheme::Pss | RsaScheme::PssMasked(_) => {
                verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
                verifier.set_rsa_pss_saltlen(RsaPssSaltlen::custom(-2))?; // any length
                if let Some(mask) = mask_of(scheme) {
                    verifier.set_rsa_mgf1_md(mask)?;
                }
            }
        }
    }
    verifier.verify_oneshot(signature, data)
}

/// Signs `data` hashed with `algorithm`.
pub fn sign(
    key: &PKey<Private>,
    algorithm: Option<HashingAlgorithm>,
    scheme: Option<RsaScheme>,
    data: &[u8],
) -> Result<Vec<u8>, ErrorStack> {
    let mut signer = match algorithm.and_then(digest) {
        Some(md) => Signer::new(md, key)?,
        None => Signer::new_without_digest(key)?,
    };
    if let Some(scheme) = scheme {
        match scheme {
            RsaScheme::Pkcs1 => signer.set_rsa_padding(Padding::PKCS1)?,
            RsaScheme::Pss | RsaScheme::PssMasked(_) => {
                signer.set_rsa_padding(Padding::PKCS1_PSS)?;
                signer.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
                if let Some(mask) = mask_of(scheme) {
                    signer.set_rsa_mgf1_md(mask)?;
                }
            }
        }
    }
    signer.sign_oneshot_to_vec(data)
}

/// RSA encryption with OAEP (`hash` given, that of the mask too) or PKCS#1
/// v1.5.
pub fn rsa_encrypt<T: openssl::pkey::HasPublic>(
    key: &PKey<T>,
    hash: Option<HashingAlgorithm>,
    data: &[u8],
) -> Result<Vec<u8>, ErrorStack> {
    rsa_encrypt_masked(key, hash, hash, data)
}

/// The same with another hash in the mask.
pub fn rsa_encrypt_masked<T: openssl::pkey::HasPublic>(
    key: &PKey<T>,
    hash: Option<HashingAlgorithm>,
    mask: Option<HashingAlgorithm>,
    data: &[u8],
) -> Result<Vec<u8>, ErrorStack> {
    let mut encrypter = Encrypter::new(key)?;
    match hash.and_then(digest) {
        Some(md) => {
            encrypter.set_rsa_padding(Padding::PKCS1_OAEP)?;
            encrypter.set_rsa_oaep_md(md)?;
            encrypter.set_rsa_mgf1_md(mask.and_then(digest).unwrap_or(md))?;
        }
        None => encrypter.set_rsa_padding(Padding::PKCS1)?,
    }
    let mut out = vec![0; encrypter.encrypt_len(data)?];
    let written = encrypter.encrypt(data, &mut out)?;
    out.truncate(written);
    Ok(out)
}

/// RSA decryption with OAEP (`hash` given, that of the mask too) or PKCS#1
/// v1.5.
pub fn rsa_decrypt(
    key: &PKey<Private>,
    hash: Option<HashingAlgorithm>,
    data: &[u8],
) -> Result<Vec<u8>, ErrorStack> {
    rsa_decrypt_masked(key, hash, hash, data)
}

/// The same with another hash in the mask.
pub fn rsa_decrypt_masked(
    key: &PKey<Private>,
    hash: Option<HashingAlgorithm>,
    mask: Option<HashingAlgorithm>,
    data: &[u8],
) -> Result<Vec<u8>, ErrorStack> {
    let mut decrypter = Decrypter::new(key)?;
    match hash.and_then(digest) {
        Some(md) => {
            decrypter.set_rsa_padding(Padding::PKCS1_OAEP)?;
            decrypter.set_rsa_oaep_md(md)?;
            decrypter.set_rsa_mgf1_md(mask.and_then(digest).unwrap_or(md))?;
        }
        None => decrypter.set_rsa_padding(Padding::PKCS1)?,
    }
    let mut out = vec![0; decrypter.decrypt_len(data)?];
    let written = decrypter.decrypt(data, &mut out)?;
    out.truncate(written);
    Ok(out)
}

fn subject(common_name: &str) -> Result<X509Name, ErrorStack> {
    let mut name = X509Name::builder()?;
    name.append_entry_by_text("C", "ES")?;
    name.append_entry_by_text("O", "KMIPKit interoperability")?;
    name.append_entry_by_text("CN", common_name)?;
    Ok(name.build())
}

/// A self-signed X.509 certificate for `key`, DER encoded.
pub fn certificate(key: &PKey<Private>, common_name: &str) -> Result<Vec<u8>, ErrorStack> {
    x509(key, common_name)?.to_der()
}

fn x509(key: &PKey<Private>, common_name: &str) -> Result<X509, ErrorStack> {
    let name = subject(common_name)?;
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    let serial = BigNum::from_u32(0x1234_5678)?.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(key)?;
    builder.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    builder.set_not_after(Asn1Time::days_from_now(30)?.as_ref())?;
    builder.sign(key, MessageDigest::sha256())?;
    Ok(builder.build())
}

/// Whether the certificate `der` is signed with the key of `authority`.
pub fn issued_by(der: &[u8], authority: &[u8]) -> Result<bool, ErrorStack> {
    let authority = X509::from_der(authority)?.public_key()?;
    X509::from_der(der)?.verify(&authority)
}

/// A certificate of this machine alone (`127.0.0.1`) and its key, in PEM: its
/// own authority, for a server and a client that this program starts.
pub fn of_this_machine() -> Result<(Vec<u8>, Vec<u8>), ErrorStack> {
    let key = ec(Nid::X9_62_PRIME256V1);
    let name = subject("127.0.0.1")?;
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(key)?;
    builder.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    builder.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
    let authority = BasicConstraints::new().critical().ca().build()?;
    builder.append_extension(authority)?;
    let context = builder.x509v3_context(None, None);
    let address = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .build(&context)?;
    builder.append_extension(address)?;
    builder.sign(key, MessageDigest::sha256())?;
    Ok((builder.build().to_pem()?, key.private_key_to_pem_pkcs8()?))
}

/// A PKCS#10 certificate request for `key`, DER encoded.
pub fn certificate_request(key: &PKey<Private>, common_name: &str) -> Result<Vec<u8>, ErrorStack> {
    let mut builder = X509Req::builder()?;
    builder.set_version(0)?;
    let name = subject(common_name)?;
    builder.set_subject_name(&name)?;
    builder.set_pubkey(key)?;
    builder.sign(key, MessageDigest::sha256())?;
    builder.build().to_der()
}

/// What a PKCS#10 request for `public` signs, and the algorithm of its signature
/// (ECDSA with SHA-256), for a private key that is not here. OpenSSL writes a
/// request with a key of its own, whose signature is left out.
pub fn request_to_sign(
    public: &PKey<Public>,
    common_name: &str,
) -> Result<(Vec<u8>, Vec<u8>), ErrorStack> {
    let mut builder = X509Req::builder()?;
    builder.set_version(0)?;
    let name = subject(common_name)?;
    builder.set_subject_name(&name)?;
    builder.set_pubkey(public)?;
    builder.sign(ec(Nid::X9_62_PRIME256V1), MessageDigest::sha256())?;
    let request = builder.build().to_der()?;
    // SEQUENCE { what is signed, its algorithm, the signature }
    let (_, fields) = first(&request);
    let (head, size) = first(fields);
    let to_sign = &fields[..head + size.len()];
    let rest = &fields[to_sign.len()..];
    let (head, size) = first(rest);
    Ok((to_sign.to_vec(), rest[..head + size.len()].to_vec()))
}

/// That request, with its signature.
pub fn signed_request(to_sign: &[u8], algorithm: &[u8], signature: &[u8]) -> Vec<u8> {
    // A BIT STRING says first how many bits of its last byte are not used.
    let signature = element(0x03, &[&[0], signature].concat());
    element(0x30, &[to_sign, algorithm, &signature].concat())
}

/// The first DER element of `der`: how long its head is, and its content.
fn first(der: &[u8]) -> (usize, &[u8]) {
    let (head, size) = match der[1] {
        short @ ..0x80 => (2, usize::from(short)),
        long => {
            let head = 2 + usize::from(long & 0x7F);
            let size = der[2..head].iter();
            (
                head,
                size.fold(0, |size, byte| size << 8 | usize::from(*byte)),
            )
        }
    };
    (head, &der[head..head + size])
}

/// A DER element.
fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let size = content.len().to_be_bytes();
    let size: Vec<u8> = size.into_iter().skip_while(|byte| *byte == 0).collect();
    let mut der = vec![tag];
    if content.len() >= 0x80 {
        der.push(0x80 | size.len() as u8);
    }
    der.extend(size);
    der.extend(content);
    der
}

/// A certificate for `public`, whose private key is not here: its authority is
/// a key of this run.
pub fn certificate_for(public: &PKey<Public>, host: &str) -> Result<X509, ErrorStack> {
    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    let name = subject("kmipkit-interop authority")?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(public)?;
    builder.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    builder.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
    let context = builder.x509v3_context(None, None);
    let host = SubjectAlternativeName::new().dns(host).build(&context)?;
    builder.append_extension(host)?;
    builder.sign(ec(Nid::X9_62_PRIME256V1), MessageDigest::sha256())?;
    Ok(builder.build())
}

/// A PKCS#12 archive with `key` and a self-signed certificate for it.
pub fn pkcs12(key: &PKey<Private>, password: &str) -> Result<Vec<u8>, ErrorStack> {
    let certificate = x509(key, "kmipkit-interop-pkcs12")?;
    Pkcs12::builder()
        .name("kmipkit-interop")
        .pkey(key)
        .cert(&certificate)
        .build2(password)?
        .to_der()
}

/// Turns a failure of the disk of this side into the failure of the check.
pub fn io<T>(result: io::Result<T>) -> Checked<T> {
    result.map_err(|error| Fail::wrong(format!("a file of this program: {error}")))
}

/// A folder for the files of a check, removed when it ends.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new(s: &mut Session) -> Checked<Folder> {
        let folder = std::env::temp_dir().join(s.name());
        io(fs::create_dir(&folder))?;
        Ok(Folder(folder))
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Its name, which no other check of any run has.
    pub fn name(&self) -> String {
        let name = self.0.file_name().expect("the name of the check");
        name.to_string_lossy().into_owned()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The fields of each `data` line of a case of tests/common/cases.txt.
pub fn common_data(case: &str) -> Vec<Vec<&'static str>> {
    let list = include_str!("../../../../tests/common/cases.txt");
    let of_case = list
        .lines()
        .skip_while(|line| line.strip_prefix("case ") != Some(case))
        .skip(1)
        .take_while(|line| !line.starts_with("case "));
    let found: Vec<Vec<&str>> = of_case
        .filter_map(|line| line.strip_prefix("data "))
        .map(|line| line.split(' ').collect())
        .collect();
    assert!(!found.is_empty(), "no data of {case}");
    found
}

/// The bytes a line has in hexadecimal; `-` is none.
pub fn unhex(text: &str) -> Vec<u8> {
    let text = if text == "-" { "" } else { text };
    let byte = |at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal");
    (0..text.len()).step_by(2).map(byte).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_is_of_who_signed_it() {
        let ours = certificate(rsa(), "ours").unwrap();
        let (other, _) = of_this_machine().unwrap();
        let other = X509::from_pem(&other).unwrap().to_der().unwrap();
        assert!(issued_by(&ours, &ours).unwrap());
        assert!(!matches!(issued_by(&ours, &other), Ok(true)));
    }
}
