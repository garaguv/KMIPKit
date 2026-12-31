//! The mechanisms of the module, and an operation with one of them: what
//! KMIP's *Sign*, *Encrypt* and *Decrypt* are asked for. A signature is verified
//! here, with the public key.

use std::sync::Arc;

use cryptoki_sys::*;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::operations::{Data, SignRequest};
use kmipkit::signing::not_one;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, DigitalSignatureAlgorithm, HashingAlgorithm,
    MaskGenerator, PaddingMethod,
};
use openssl::asn1::Asn1Object;
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::hash::{Hasher, MessageDigest};
use openssl::md::Md;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::RsaPssSaltlen;
use zeroize::Zeroizing;

use crate::memory::{Mechanism, Output, Parameter, Rv};
use crate::module::append;
use crate::token::{Kind, Object, Token, failed};

/// The most data of one operation: it is kept until the last part comes, since
/// KMIP servers need not take it in parts, and it is what fits in a message of
/// the library's default limit with room for the rest of it.
pub const MOST: usize = 15 << 20;

/// The block of AES.
const BLOCK: usize = 16;

/// What an operation does.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Job {
    Sign,
    Verify,
    Encrypt,
    Decrypt,
}

/// A mechanism: what it is for, and the least and the most a key may have (bits
/// for RSA and curves, bytes for AES, as PKCS#11 counts them).
pub struct Known {
    pub kind: CK_MECHANISM_TYPE,
    pub flags: CK_FLAGS,
    least: CK_ULONG,
    pub most: CK_ULONG,
    way: Way,
}

impl Known {
    /// The least a key may have with the OpenSSL in use: the FIPS provider of
    /// some systems takes no RSA key of 1024 bits.
    pub fn least(&self) -> CK_ULONG {
        match self.way {
            Way::Pkcs1(_) | Way::Pss(_) if !takes_rsa(self.least as usize) => 2048,
            _ => self.least,
        }
    }
}

/// Whether the OpenSSL in use checks signatures of RSA keys of so many bits.
fn takes_rsa(bits: usize) -> bool {
    // A number of that length: nobody has the key, and nothing is checked with it.
    let key = BigNum::from_slice(&vec![0xff; bits / 8])
        .and_then(|modulus| Rsa::from_public_components(modulus, BigNum::from_u32(65537)?))
        .and_then(PKey::from_rsa);
    key.and_then(|key| check(&key, &Parameter::None, Some(SHA256)))
        .is_ok()
}

/// How a mechanism works. A `Hash` is that of the mechanism; without one, the
/// program gives the hash and not the message.
#[derive(Clone, Copy)]
enum Way {
    /// RSASSA-PKCS1-v1_5.
    Pkcs1(Option<Hash>),
    /// RSASSA-PSS.
    Pss(Option<Hash>),
    Ecdsa(Option<Hash>),
    Cbc {
        pads: bool,
    },
    Gcm,
    /// The hash alone, made here: Java signs with RSASSA-PSS only on a token
    /// that has it.
    Digest(Hash),
}

/// A hash, with the names KMIP has for it and for the signatures with it.
#[derive(Clone, Copy)]
struct Hash {
    nid: Nid,
    size: usize,
    name: HashingAlgorithm,
    rsa: DigitalSignatureAlgorithm,
    ecdsa: DigitalSignatureAlgorithm,
    /// Its numbers in PKCS#11: alone, and in MGF1.
    mechanism: CK_MECHANISM_TYPE,
    mask: CK_RSA_PKCS_MGF_TYPE,
}

macro_rules! hash {
    ($nid:ident, $size:literal, $name:ident, $rsa:ident, $ecdsa:ident, $mechanism:ident, $mask:ident) => {
        Hash {
            nid: Nid::$nid,
            size: $size,
            name: HashingAlgorithm::$name,
            rsa: DigitalSignatureAlgorithm::$rsa,
            ecdsa: DigitalSignatureAlgorithm::$ecdsa,
            mechanism: $mechanism,
            mask: $mask,
        }
    };
}

#[rustfmt::skip] // one line each
const HASHES: [Hash; 5] = [SHA1, SHA224, SHA256, SHA384, SHA512];
#[rustfmt::skip]
const SHA1: Hash = hash!(SHA1, 20, Sha1, Sha1WithRsaEncryption, EcdsaWithSha1, CKM_SHA_1, CKG_MGF1_SHA1);
#[rustfmt::skip]
const SHA224: Hash = hash!(SHA224, 28, Sha224, Sha224WithRsaEncryption, EcdsaWithSha224, CKM_SHA224, CKG_MGF1_SHA224);
#[rustfmt::skip]
const SHA256: Hash = hash!(SHA256, 32, Sha256, Sha256WithRsaEncryption, EcdsaWithSha256, CKM_SHA256, CKG_MGF1_SHA256);
#[rustfmt::skip]
const SHA384: Hash = hash!(SHA384, 48, Sha384, Sha384WithRsaEncryption, EcdsaWithSha384, CKM_SHA384, CKG_MGF1_SHA384);
#[rustfmt::skip]
const SHA512: Hash = hash!(SHA512, 64, Sha512, Sha512WithRsaEncryption, EcdsaWithSha512, CKM_SHA512, CKG_MGF1_SHA512);

const SIGNS: CK_FLAGS = CKF_SIGN | CKF_VERIFY;
const CURVES: CK_FLAGS = SIGNS | CKF_EC_F_P | CKF_EC_OID | CKF_EC_UNCOMPRESS;
const CIPHERS: CK_FLAGS = CKF_ENCRYPT | CKF_DECRYPT;

const fn rsa(kind: CK_MECHANISM_TYPE, way: Way) -> Known {
    Known {
        kind,
        flags: SIGNS,
        least: 1024,
        most: 16384,
        way,
    }
}

const fn curve(kind: CK_MECHANISM_TYPE, hash: Option<Hash>) -> Known {
    Known {
        kind,
        flags: CURVES,
        least: 256,
        most: 521,
        way: Way::Ecdsa(hash),
    }
}

const fn aes(kind: CK_MECHANISM_TYPE, way: Way) -> Known {
    Known {
        kind,
        flags: CIPHERS,
        least: 16,
        most: 32,
        way,
    }
}

const fn digest(hash: Hash) -> Known {
    Known {
        kind: hash.mechanism,
        flags: CKF_DIGEST,
        least: 0,
        most: 0,
        way: Way::Digest(hash),
    }
}

/// Every mechanism of the module.
pub const MECHANISMS: &[Known] = &[
    rsa(CKM_RSA_PKCS, Way::Pkcs1(None)),
    rsa(CKM_SHA256_RSA_PKCS, Way::Pkcs1(Some(SHA256))),
    rsa(CKM_SHA384_RSA_PKCS, Way::Pkcs1(Some(SHA384))),
    rsa(CKM_SHA512_RSA_PKCS, Way::Pkcs1(Some(SHA512))),
    rsa(CKM_RSA_PKCS_PSS, Way::Pss(None)),
    rsa(CKM_SHA256_RSA_PKCS_PSS, Way::Pss(Some(SHA256))),
    rsa(CKM_SHA384_RSA_PKCS_PSS, Way::Pss(Some(SHA384))),
    rsa(CKM_SHA512_RSA_PKCS_PSS, Way::Pss(Some(SHA512))),
    curve(CKM_ECDSA, None),
    curve(CKM_ECDSA_SHA256, Some(SHA256)),
    curve(CKM_ECDSA_SHA384, Some(SHA384)),
    curve(CKM_ECDSA_SHA512, Some(SHA512)),
    aes(CKM_AES_CBC, Way::Cbc { pads: false }),
    aes(CKM_AES_CBC_PAD, Way::Cbc { pads: true }),
    aes(CKM_AES_GCM, Way::Gcm),
    digest(SHA256),
    digest(SHA384),
    digest(SHA512),
];

/// A hash that is being made, and how long it is.
pub struct Digest {
    hasher: Hasher,
    pub size: usize,
}

impl Digest {
    pub fn new(mechanism: &Mechanism) -> Rv<Digest> {
        let mut all = MECHANISMS.iter();
        let known = all.find(|known| known.kind == mechanism.kind);
        match (known.map(|known| known.way), &mechanism.parameter) {
            (Some(Way::Digest(hash)), Parameter::None) => Ok(Digest {
                hasher: Hasher::new(digest_of(hash)?).map_err(broken)?,
                size: hash.size,
            }),
            (Some(Way::Digest(_)), _) => Err(CKR_MECHANISM_PARAM_INVALID),
            _ => Err(CKR_MECHANISM_INVALID),
        }
    }

    pub fn add(&mut self, data: &[u8]) -> Rv {
        self.hasher.update(data).map_err(broken)
    }

    pub fn end(mut self, last: &[u8]) -> Rv<Output> {
        self.add(last)?;
        let hashed = self.hasher.finish().map_err(broken)?;
        Ok(Output::Bytes(Zeroizing::new(hashed.to_vec())))
    }
}

fn digest_of(hash: Hash) -> Rv<MessageDigest> {
    MessageDigest::from_nid(hash.nid).ok_or(CKR_FUNCTION_FAILED)
}

/// An operation that began.
pub struct Operation {
    job: Job,
    way: Way,
    parameter: Parameter,
    key: Arc<Object>,
    data: Zeroizing<Vec<u8>>,
}

impl Operation {
    pub fn new(job: Job, mechanism: Mechanism, key: Arc<Object>) -> Rv<Operation> {
        let flag = match job {
            Job::Sign => CKF_SIGN,
            Job::Verify => CKF_VERIFY,
            Job::Encrypt => CKF_ENCRYPT,
            Job::Decrypt => CKF_DECRYPT,
        };
        let known = MECHANISMS
            .iter()
            .find(|known| known.kind == mechanism.kind && known.flags & flag != 0)
            .ok_or(CKR_MECHANISM_INVALID)?;
        let fits = matches!(
            (known.way, &key.kind),
            (Way::Pkcs1(_) | Way::Pss(_), Kind::Rsa(_))
                | (Way::Ecdsa(_), Kind::Ec(..))
                | (Way::Cbc { .. } | Way::Gcm, Kind::Aes(_))
        );
        let class = match job {
            Job::Sign => CKO_PRIVATE_KEY,
            Job::Verify => CKO_PUBLIC_KEY,
            Job::Encrypt | Job::Decrypt => CKO_SECRET_KEY,
        };
        if !fits || key.class != class {
            return Err(CKR_KEY_TYPE_INCONSISTENT);
        }
        if !key.may(job) {
            return Err(CKR_KEY_FUNCTION_NOT_PERMITTED);
        }
        let right = match (known.way, &mechanism.parameter) {
            (Way::Pkcs1(_) | Way::Ecdsa(_), Parameter::None) => true,
            (Way::Pss(hash), Parameter::Pss(pss)) => {
                let asked = pss.hashAlg;
                let known = |hash: Hash| hash.mechanism == asked;
                hash.map_or_else(|| HASHES.into_iter().any(known), known)
                    && HASHES.iter().any(|hash| hash.mask == pss.mgf)
                    && usize::try_from(pss.sLen).is_ok_and(|salt| salt <= key.size())
            }
            (Way::Cbc { .. }, Parameter::Bytes(iv)) => iv.len() == BLOCK,
            (Way::Gcm, Parameter::Gcm { iv, tag_bits, .. }) => {
                !iv.is_empty() && matches!(tag_bits, 96 | 104 | 112 | 120 | 128)
            }
            _ => false,
        };
        if !right {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
        // What OpenSSL refuses to verify, its FIPS provider above all, is said now,
        // and the KMS signs nothing in vain.
        if let Kind::Rsa(public) | Kind::Ec(public, _) = &key.kind {
            let hash = match (known.way, &mechanism.parameter) {
                (Way::Pkcs1(hash), _) => hash,
                (_, Parameter::Pss(pss)) => {
                    let asked = pss.hashAlg;
                    HASHES.into_iter().find(|hash| hash.mechanism == asked)
                }
                _ => None,
            };
            check(public, &mechanism.parameter, hash).map_err(|why| {
                log::error!("{}: OpenSSL does not take it: {why}", key.uid);
                refused(&why)
            })?;
        }
        Ok(Operation {
            job,
            way: known.way,
            parameter: mechanism.parameter,
            key,
            data: Zeroizing::default(),
        })
    }

    pub fn add(&mut self, data: &[u8]) -> Rv {
        self.fits(data.len())?;
        append(&mut self.data, data);
        Ok(())
    }

    /// The length with `more` bytes, if the module takes as many.
    pub fn fits(&self, more: usize) -> Rv<usize> {
        let length = self.data.len().saturating_add(more);
        if length > MOST {
            log::warn!("more than {MOST} bytes in one operation: the module takes no more");
            return Err(self.range());
        }
        Ok(length)
    }

    /// The error of data that is not as long as it must be.
    fn range(&self) -> CK_RV {
        match self.job {
            Job::Decrypt => CKR_ENCRYPTED_DATA_LEN_RANGE,
            _ => CKR_DATA_LEN_RANGE,
        }
    }

    /// The length of the result for `length` bytes of data, and whether it is
    /// that and not less.
    fn result(&self, length: usize) -> Rv<(usize, bool)> {
        let whole = length.is_multiple_of(BLOCK);
        Ok(match (self.way, self.job) {
            (Way::Pkcs1(_) | Way::Pss(_) | Way::Ecdsa(_), _) => (self.key.size(), true),
            (Way::Cbc { pads: true }, Job::Encrypt) => (length + BLOCK - length % BLOCK, true),
            (Way::Cbc { pads: true }, _) if whole && length > 0 => (length, false),
            (Way::Cbc { pads: false }, _) if whole => (length, true),
            (Way::Gcm, Job::Encrypt) => (length + self.tag(), true),
            (Way::Gcm, _) if length >= self.tag() => (length - self.tag(), true),
            _ => return Err(self.range()),
        })
    }

    /// The length of the tag of GCM.
    fn tag(&self) -> usize {
        match &self.parameter {
            Parameter::Gcm { tag_bits, .. } => *tag_bits as usize / 8,
            _ => 0,
        }
    }

    /// The result, with `last` after the data that came before. What came
    /// before stays for the call that brings more room.
    pub fn end(&self, token: &Token, last: &[u8], room: Option<usize>) -> Rv<Output> {
        let length = self.fits(last.len())?;
        let (size, exact) = self.result(length)?;
        match room {
            None => return Ok(Output::Size(size)),
            Some(room) if exact && room < size => return Ok(Output::Size(size)),
            Some(_) => {}
        }
        let mut data = Zeroizing::new(Vec::with_capacity(length));
        data.extend_from_slice(&self.data);
        data.extend_from_slice(last);
        let result = match self.job {
            Job::Sign | Job::Verify => self.sign(token, data)?,
            // CBC of nothing, without padding, is nothing.
            _ if size == 0 && !matches!(self.way, Way::Gcm) => data,
            _ => self.cipher(token, data)?,
        };
        if exact && result.len() != size {
            log::error!(
                "{}: the KMS gave {} bytes, and they are {size}",
                self.key.uid,
                result.len()
            );
            return Err(CKR_FUNCTION_FAILED);
        }
        match room {
            Some(room) if room < result.len() => Ok(Output::Size(result.len())),
            _ => Ok(Output::Bytes(result)),
        }
    }

    fn sign(&self, token: &Token, data: Zeroizing<Vec<u8>>) -> Rv<Zeroizing<Vec<u8>>> {
        let (hash, hashed) = self.hashed(&data)?;
        let whole = match self.way {
            Way::Pkcs1(hash) | Way::Pss(hash) | Way::Ecdsa(hash) => hash.is_some(),
            _ => false,
        };
        // The message if the module has it, and not its hash: KMIP lets both,
        // and every server known signs a message as it should.
        let (data, digested) = match whole {
            true => (Some(Data::from(data.to_vec())), None),
            false => (None, Some(hashed.clone())),
        };
        let mut parameters = CryptographicParameters::new().hashing_algorithm(hash.name);
        // The scheme is said twice, by its parts and by its name.
        // INTEROP 2026-12-22 -- Cosmian KMS 5.30.0 signs with PSS if only the
        // Padding Method says PKCS#1 v1.5, and with SHA-256 if only the Hashing
        // Algorithm says the hash of ECDSA (docs/interop/cosmian-kms-5.31.0.md,
        // D10 and D11). KMIP 2.1, Cryptographic Parameters, has both fields, and
        // here they agree. PSS has no name here: Utimaco ESKM 8.54.9 refuses it
        // (2026-12-23).
        parameters = match &self.parameter {
            Parameter::Pss(pss) => {
                let mask = pss.mgf;
                let mask = HASHES.iter().find(|hash| hash.mask == mask);
                parameters
                    .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
                    .padding_method(PaddingMethod::Pss)
                    .mask_generator(MaskGenerator::Mgf1)
                    .mask_generator_hashing_algorithm(mask.map_or(hash.name, |mask| mask.name))
                    .salt_length(pss.sLen as i32)
            }
            _ if matches!(self.way, Way::Ecdsa(_)) => parameters
                .cryptographic_algorithm(CryptographicAlgorithm::Ecdsa)
                .digital_signature_algorithm(hash.ecdsa),
            _ => parameters
                .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
                .padding_method(PaddingMethod::Pkcs1V1_5)
                .digital_signature_algorithm(hash.rsa),
        };
        let request = SignRequest::default().with(|made| {
            made.unique_identifier = Some(self.key.uid.clone());
            made.cryptographic_parameters = Some(parameters);
            made.data = data;
            made.digested_data = digested;
        });
        let answer = token.client()?.send(&request);
        let answer = answer.map_err(|why| failed("Sign", &self.key.uid, &why))?;
        let signature = answer.signature_data.unwrap_or_default();
        let signature = match self.way {
            Way::Ecdsa(_) => plain(&signature, self.key.size()).unwrap_or(signature),
            _ => signature,
        };
        // Whoever gets a wrong signature sees an error that says nothing of the
        // KMS, or somebody else sees it, later.
        if !self.valid(hash, &hashed, &signature)? {
            log::error!(
                "{}: the signature the KMS made is not one of what it was given; not handed out{}",
                self.key.uid,
                match whole {
                    true => "",
                    false => " (does it hash the Digested Data again?)",
                }
            );
            return Err(CKR_FUNCTION_FAILED);
        }
        Ok(Zeroizing::new(signature))
    }

    /// Whether `signature` is of what came before and `last`.
    pub fn verify(mut self, last: &[u8], signature: &[u8]) -> Rv {
        self.add(last)?;
        let (hash, hashed) = self.hashed(&self.data)?;
        if signature.len() != self.key.size() {
            return Err(CKR_SIGNATURE_LEN_RANGE);
        }
        match self.valid(hash, &hashed, signature)? {
            true => Ok(()),
            false => Err(CKR_SIGNATURE_INVALID),
        }
    }

    /// The hash that is signed, and which one it is: that of `data`, or what
    /// `data` says.
    fn hashed(&self, data: &[u8]) -> Rv<(Hash, Vec<u8>)> {
        let of = |hash: Hash| {
            let hashed = openssl::hash::hash(digest_of(hash)?, data).map_err(broken)?;
            Ok((hash, hashed.to_vec()))
        };
        match (self.way, &self.parameter) {
            (Way::Pkcs1(Some(hash)) | Way::Pss(Some(hash)) | Way::Ecdsa(Some(hash)), _) => of(hash),
            // A DigestInfo (RFC 8017, 9.2), which says the hash.
            (Way::Pkcs1(None), _) => {
                for hash in HASHES {
                    let head = digest_info(hash).map_err(broken)?;
                    if let Some(hashed) = data.strip_prefix(&head[..])
                        && hashed.len() == hash.size
                    {
                        return Ok((hash, hashed.to_vec()));
                    }
                }
                log::warn!(
                    "CKM_RSA_PKCS signs the DigestInfo of a hash of the SHA family, and this is not one"
                );
                Err(CKR_DATA_INVALID)
            }
            (Way::Pss(None), Parameter::Pss(pss)) => {
                let asked = pss.hashAlg;
                HASHES
                    .into_iter()
                    .find(|hash| hash.mechanism == asked && hash.size == data.len())
                    .map(|hash| (hash, data.to_vec()))
                    .ok_or(CKR_DATA_LEN_RANGE)
            }
            // Which hash it is makes no difference to ECDSA; its length does.
            _ => HASHES
                .into_iter()
                .find(|hash| hash.size == data.len())
                .map(|hash| (hash, data.to_vec()))
                .ok_or(CKR_DATA_LEN_RANGE),
        }
    }

    /// Whether the signature is of what was hashed; an error is that OpenSSL
    /// could not check it here, which says nothing of the signature.
    fn valid(&self, hash: Hash, hashed: &[u8], signature: &[u8]) -> Rv<bool> {
        let checked = match &self.key.kind {
            Kind::Rsa(public) => self.valid_rsa(public, hash, hashed, signature),
            Kind::Ec(public, _) => valid_ec(public, hashed, signature),
            _ => Ok(false),
        };
        checked.map_err(|why| {
            log::error!(
                "{}: the signature could not be checked here: OpenSSL: {why}",
                self.key.uid
            );
            refused(&why)
        })
    }

    fn valid_rsa(
        &self,
        public: &PKey<Public>,
        hash: Hash,
        hashed: &[u8],
        signature: &[u8],
    ) -> Result<bool, ErrorStack> {
        let mut context = check(public, &self.parameter, Some(hash))?;
        context.verify(hashed, signature).or_else(not_one)
    }

    fn cipher(&self, token: &Token, mut data: Zeroizing<Vec<u8>>) -> Rv<Zeroizing<Vec<u8>>> {
        let mut parameters =
            CryptographicParameters::new().cryptographic_algorithm(CryptographicAlgorithm::Aes);
        parameters = match self.way {
            Way::Gcm => parameters
                .block_cipher_mode(BlockCipherMode::Gcm)
                .tag_length(self.tag() as i32),
            Way::Cbc { pads } => parameters
                .block_cipher_mode(BlockCipherMode::Cbc)
                .padding_method(match pads {
                    true => PaddingMethod::Pkcs5,
                    false => PaddingMethod::None,
                }),
            _ => return Err(CKR_FUNCTION_FAILED),
        };
        let (iv, additional) = match &self.parameter {
            Parameter::Bytes(iv) => (iv.clone(), Vec::new()),
            Parameter::Gcm { iv, additional, .. } => (iv.clone(), additional.clone()),
            _ => return Err(CKR_FUNCTION_FAILED),
        };
        let mut client = token.client()?;
        let uid = &self.key.uid;
        if self.job == Job::Decrypt {
            // PKCS#11 has the tag after the data, and KMIP apart.
            let end = data.len() - self.tag();
            let tag = data.split_off(end);
            let mut call = client.decrypt(uid, &data[..]).parameters(parameters).iv(iv);
            if !tag.is_empty() {
                call = call.tag(tag);
            }
            if !additional.is_empty() {
                call = call.additional_data(additional);
            }
            let answer = call.send().map_err(|why| failed("Decrypt", uid, &why))?;
            let plain = answer.data.map(|data| data.to_vec()).unwrap_or_default();
            return Ok(Zeroizing::new(plain));
        }
        let mut call = client
            .encrypt(uid, &data[..])
            .parameters(parameters)
            .iv(iv.clone());
        if !additional.is_empty() {
            call = call.additional_data(additional);
        }
        let answer = call.send().map_err(|why| failed("Encrypt", uid, &why))?;
        // What is encrypted with another cannot be opened with that of the program.
        if answer.iv_counter_nonce.is_some_and(|used| used != iv) {
            log::error!("{uid}: the KMS encrypted with an IV of its own; not handed out");
            return Err(CKR_FUNCTION_FAILED);
        }
        let mut sealed = answer.data.map(|data| data.to_vec()).unwrap_or_default();
        sealed.extend(answer.authenticated_encryption_tag.unwrap_or_default());
        Ok(Zeroizing::new(sealed))
    }
}

/// The start of the check of a signature: of RSA with its padding and the hash, if
/// it is known yet, and of a curve without them.
fn check(
    public: &PKey<Public>,
    parameter: &Parameter,
    hash: Option<Hash>,
) -> Result<PkeyCtx<Public>, ErrorStack> {
    let md = |hash: Hash| Md::from_nid(hash.nid).ok_or_else(ErrorStack::get);
    let mut context = PkeyCtx::new(public)?;
    context.verify_init()?;
    let Some(hash) = hash else {
        return Ok(context);
    };
    if let Parameter::Pss(pss) = parameter {
        context.set_rsa_padding(Padding::PKCS1_PSS)?;
        context.set_signature_md(md(hash)?)?;
        let mask = pss.mgf;
        if let Some(mask) = HASHES.into_iter().find(|hash| hash.mask == mask) {
            context.set_rsa_mgf1_md(md(mask)?)?;
        }
        context.set_rsa_pss_saltlen(RsaPssSaltlen::custom(pss.sLen as i32))?;
    } else {
        context.set_rsa_padding(Padding::PKCS1)?;
        context.set_signature_md(md(hash)?)?;
    }
    Ok(context)
}

/// The code of a check that OpenSSL would not make, by the reason its provider
/// gives: `ERR_LIB_PROV` of openssl/err.h, and `PROV_R_*` of openssl/proverr.h.
fn refused(why: &ErrorStack) -> CK_RV {
    let reasons = why.errors().iter();
    reasons
        .filter(|error| error.library_code() == 57)
        .find_map(|error| match error.reason_code() {
            // INVALID_KEY_LENGTH.
            105 => Some(CKR_KEY_SIZE_RANGE),
            // INVALID_SALT_LENGTH, INVALID_DIGEST, DIGEST_NOT_ALLOWED.
            112 | 122 | 174 => Some(CKR_MECHANISM_PARAM_INVALID),
            _ => None,
        })
        .unwrap_or(CKR_FUNCTION_FAILED)
}

/// What OpenSSL could not do, which is not the caller's.
fn broken(why: ErrorStack) -> CK_RV {
    log::error!("OpenSSL: {why}");
    CKR_FUNCTION_FAILED
}

/// `r` and `s` as PKCS#11 has them, one after the other in as many bytes as the
/// order of the curve, from the DER that servers give. KMIP does not say how the
/// signature is written: `None` is what is not DER, and is `r` and `s` already.
fn plain(signature: &[u8], size: usize) -> Option<Vec<u8>> {
    let parsed = EcdsaSig::from_der(signature).ok()?;
    if parsed.to_der().ok()? != signature {
        return None;
    }
    let half = i32::try_from(size / 2).ok()?;
    let mut both = parsed.r().to_vec_padded(half).ok()?;
    both.extend(parsed.s().to_vec_padded(half).ok()?);
    Some(both)
}

fn valid_ec(public: &PKey<Public>, hashed: &[u8], signature: &[u8]) -> Result<bool, ErrorStack> {
    let (r, s) = signature.split_at(signature.len() / 2);
    let signature =
        EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?;
    check(public, &Parameter::None, None)?
        .verify(hashed, &signature.to_der()?)
        .or_else(not_one)
}

/// What goes before a hash in its DigestInfo: SEQUENCE { SEQUENCE { the hash,
/// NULL }, OCTET STRING }.
fn digest_info(hash: Hash) -> Result<Vec<u8>, ErrorStack> {
    let name = Asn1Object::from_str(hash.nid.short_name()?)?;
    let name = name.as_slice();
    let (inner, size) = (name.len() as u8, hash.size as u8);
    let mut head = vec![0x30, inner + size + 8, 0x30, inner + 4, 0x06, inner];
    head.extend_from_slice(name);
    head.extend([0x05, 0x00, 0x04, size]);
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_info_is_that_of_rfc_8017() {
        let head = digest_info(SHA256).unwrap();
        let known = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        assert_eq!(head, known);
        // The only one whose name is shorter.
        let known = [
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
            0x14,
        ];
        assert_eq!(digest_info(SHA1).unwrap(), known);
    }

    #[test]
    fn a_signature_of_a_curve_is_read_in_both_forms() {
        let number = |byte| BigNum::from_slice(&[byte; 3]).unwrap();
        let signature = EcdsaSig::from_private_components(number(1), number(2)).unwrap();
        let both = plain(&signature.to_der().unwrap(), 64).unwrap();
        assert_eq!(both.len(), 64);
        assert_eq!(both[28..32], [0, 1, 1, 1]);
        assert_eq!(both[60..], [0, 2, 2, 2]);
        assert_eq!(plain(&both, 64), None);
    }

    /// A hash longer than the curve is cut, and numbers that no signature has
    /// are no error of the module's.
    #[test]
    fn a_signature_of_a_curve_that_is_not_one_is_not_valid() {
        let group = openssl::ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let private = openssl::ec::EcKey::generate(&group).unwrap();
        let private = PKey::from_ec_key(private).unwrap();
        let public = PKey::public_key_from_der(&private.public_key_to_der().unwrap()).unwrap();
        for hashed in [[7; 32].to_vec(), [7; 64].to_vec()] {
            let mut context = PkeyCtx::new(&private).unwrap();
            context.sign_init().unwrap();
            let mut signature = Vec::new();
            context.sign_to_vec(&hashed, &mut signature).unwrap();
            let good = plain(&signature, 64).unwrap();
            assert!(valid_ec(&public, &hashed, &good).unwrap());
            for half in [[0; 32], [0xff; 32]] {
                for wrong in [[&half, &good[32..]].concat(), [&good[..32], &half].concat()] {
                    assert!(!valid_ec(&public, &hashed, &wrong).unwrap());
                }
            }
            assert!(!valid_ec(&public, &[8; 32], &good).unwrap());
            // OpenSSL cannot check it: that is not a wrong signature. Its FIPS provider has no X25519.
            if let Ok(other) = PKey::generate_x25519() {
                let other = other.raw_public_key().unwrap();
                let other = PKey::public_key_from_raw_bytes(&other, openssl::pkey::Id::X25519);
                assert!(valid_ec(&other.unwrap(), &hashed, &good).is_err());
            }
        }
    }
}
