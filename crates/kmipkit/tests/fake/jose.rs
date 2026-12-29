//! What [`FakeServer::signs_tokens`] turns on: Create Key Pair of RSA, EC
//! (P-256, P-384, P-521), Ed25519 and Ed448, and Sign with them, and with
//! those a client registers as PKCS#8, for real: what the tests of
//! `kmipkit::jws` send to. ML-DSA-65 is that of `post_quantum.rs`, if this
//! machine can do it.
//!
//! It signs as KMIP says: with the parameters of the request, and those that
//! are not there with the value KMIP gives them (the mask of RSASSA-PSS, with
//! SHA-1). ECDSA is answered in DER, or as R and S if
//! [`FakeServer::ecdsa_as_two_numbers`].

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::spec::{
    CryptographicUsageMask, DigitalSignatureAlgorithm, HashingAlgorithm, KeyFormatType,
    PaddingMethod, RecommendedCurve, ValidityIndicator,
};
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::md::{Md, MdRef};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};

use super::*;

pub(super) fn refused(message: impl ToString) -> Failure {
    (ResultReason::CryptographicFailure, message.to_string())
}

pub(super) fn digest(hash: HashingAlgorithm) -> MessageDigest {
    match hash {
        HashingAlgorithm::Sha1 => MessageDigest::sha1(),
        HashingAlgorithm::Sha256 => MessageDigest::sha256(),
        HashingAlgorithm::Sha384 => MessageDigest::sha384(),
        HashingAlgorithm::Sha512 => MessageDigest::sha512(),
        other => panic!("no test signs with {other:?}"),
    }
}

pub(super) fn md(hash: HashingAlgorithm) -> &'static MdRef {
    Md::from_nid(digest(hash).type_()).expect("a hash of OpenSSL")
}

/// The hash and the padding of a *Digital Signature Algorithm*.
fn said_by(
    algorithm: DigitalSignatureAlgorithm,
) -> Option<(HashingAlgorithm, Option<PaddingMethod>)> {
    use DigitalSignatureAlgorithm as D;
    let pkcs1 = Some(PaddingMethod::Pkcs1V1_5);
    Some(match algorithm {
        D::Sha256WithRsaEncryption => (HashingAlgorithm::Sha256, pkcs1),
        D::Sha384WithRsaEncryption => (HashingAlgorithm::Sha384, pkcs1),
        D::Sha512WithRsaEncryption => (HashingAlgorithm::Sha512, pkcs1),
        D::EcdsaWithSha256 => (HashingAlgorithm::Sha256, None),
        D::EcdsaWithSha384 => (HashingAlgorithm::Sha384, None),
        D::EcdsaWithSha512 => (HashingAlgorithm::Sha512, None),
        _ => return None,
    })
}

fn signature(
    key: &PKey<Private>,
    asked: &CryptographicParameters,
    data: &[u8],
    digested: bool,
) -> Result<Vec<u8>, Failure> {
    if key.id() != Id::RSA && key.id() != Id::EC {
        if digested {
            return Err(refused("this key signs messages, not digests"));
        }
        return Signer::new_without_digest(key)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(data))
            .map_err(refused);
    }
    let sign = || {
        let mut context = PkeyCtx::new(key)?;
        context.sign_init()?;
        let digest = prepared(&mut context, key.id(), asked, data, digested)?;
        let mut signature = Vec::new();
        context.sign_to_vec(&digest, &mut signature)?;
        Ok(signature)
    };
    sign().map_err(|Unusable(why)| why)
}

/// Whether `signed` is the signature that [`signature`] makes of `data`.
fn verifies(
    key: &PKey<Public>,
    asked: &CryptographicParameters,
    data: &[u8],
    digested: bool,
    signed: &[u8],
) -> Result<bool, Failure> {
    if key.id() != Id::RSA && key.id() != Id::EC {
        return Verifier::new_without_digest(key)
            .and_then(|mut verifier| verifier.verify_oneshot(signed, data))
            .map_err(refused);
    }
    let verify = || {
        let mut context = PkeyCtx::new(key)?;
        context.verify_init()?;
        let digest = prepared(&mut context, key.id(), asked, data, digested)?;
        // An error is a signature that is not even of that form.
        Ok(context.verify(&digest, signed).unwrap_or(false))
    };
    verify().map_err(|Unusable(why)| why)
}

/// Why a key is not used: what the request says, or OpenSSL.
struct Unusable(Failure);

impl From<Failure> for Unusable {
    fn from(why: Failure) -> Unusable {
        Unusable(why)
    }
}

impl From<ErrorStack> for Unusable {
    fn from(why: ErrorStack) -> Unusable {
        Unusable(refused(why))
    }
}

/// Has `context`, of an RSA or EC key, sign or verify as `asked`, and gives
/// the digest of `data`.
fn prepared<T>(
    context: &mut PkeyCtx<T>,
    kind: Id,
    asked: &CryptographicParameters,
    data: &[u8],
    digested: bool,
) -> Result<Vec<u8>, Unusable> {
    let mut hash = asked.hashing_algorithm.and_then(|hash| hash.known());
    let mut padding = asked.padding_method.and_then(|padding| padding.known());
    let named = asked.digital_signature_algorithm;
    if let Some(named) = named.and_then(|named| named.known()) {
        let said = said_by(named).ok_or_else(|| refused("not an algorithm of a token"))?;
        if hash.is_some_and(|hash| hash != said.0) || (padding.is_some() && padding != said.1) {
            let why = "the Cryptographic Parameters contradict each other";
            return Err(refused(why).into());
        }
        (hash, padding) = (Some(said.0), said.1);
    }
    let hash = hash.ok_or_else(|| refused("no Hashing Algorithm"))?;
    let mask = asked.mask_generator_hashing_algorithm;
    let mask = mask.map_or(Some(HashingAlgorithm::Sha1), |hash| hash.known());
    if kind == Id::RSA {
        let pss = padding == Some(PaddingMethod::Pss);
        // Before the padding, as in `real.rs`.
        context.set_signature_md(md(hash))?;
        context.set_rsa_padding(if pss {
            Padding::PKCS1_PSS
        } else {
            Padding::PKCS1
        })?;
        if pss {
            let mask = mask.expect("a hash of KMIP");
            // The block, not the digest, of the mask's hash (KMIP 2.1 §4.16).
            let salt = asked
                .salt_length
                .unwrap_or(digest(mask).block_size() as i32);
            context.set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt))?;
            context.set_rsa_mgf1_md(md(mask))?;
        }
    }
    Ok(match digested {
        true => data.to_vec(),
        false => openssl::hash::hash(digest(hash), data)?.to_vec(),
    })
}

impl FakeServer {
    pub(super) fn jose_create_key_pair(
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
        let length = length_of(&common);
        let curve = common.iter().find_map(|attribute| match attribute {
            Attribute::CryptographicDomainParameters(domain) => {
                domain.recommended_curve.and_then(|curve| curve.known())
            }
            _ => None,
        });
        let ec =
            |curve: Nid| PKey::from_ec_key(EcKey::generate(&*EcGroup::from_curve_name(curve)?)?);
        let key = match (algorithm, length, curve) {
            (Some(CryptographicAlgorithm::MlDsa65), ..) => {
                return self.pq_create_key_pair(fields, version);
            }
            (Some(CryptographicAlgorithm::Rsa), Some(bits), _) => {
                Rsa::generate(bits as u32).and_then(PKey::from_rsa)
            }
            (Some(CryptographicAlgorithm::Ed25519), ..) => PKey::generate_ed25519(),
            (Some(CryptographicAlgorithm::Ed448), ..) => PKey::generate_ed448(),
            (_, _, Some(RecommendedCurve::P256)) | (_, Some(256), None) => {
                ec(Nid::X9_62_PRIME256V1)
            }
            (_, _, Some(RecommendedCurve::P384)) | (_, Some(384), None) => ec(Nid::SECP384R1),
            (_, _, Some(RecommendedCurve::P521)) | (_, Some(521), None) => ec(Nid::SECP521R1),
            _ => return Err((ResultReason::InvalidField, "not a key of a token".into())),
        }
        .map_err(refused)?;
        let block = |format, bytes: Vec<u8>| {
            let mut block = KeyBlock::new(format, bytes);
            block.cryptographic_algorithm = algorithm.map(Into::into);
            block.cryptographic_length = length;
            block
        };
        let with = |own: Option<Vec<Attribute>>| [common.clone(), own.unwrap_or_default()].concat();
        let private = key.private_key_to_pkcs8().map_err(refused)?;
        let private = self.store(
            ManagedObject::PrivateKey(block(KeyFormatType::Pkcs8, private)),
            with(request.private_key_attributes),
        );
        let mut public = key.public_key_to_der().map_err(refused)?;
        if self.spoils_public_keys {
            public.fill(0);
        }
        let public = self.store(
            ManagedObject::PublicKey(block(KeyFormatType::X509, public)),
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

    pub(super) fn jose_sign(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = SignRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let bytes = self.usable(&id, CryptographicUsageMask::SIGN)?;
        let (data, digested) = match (&request.data, &request.digested_data) {
            (Some(Data::Bytes(data)), None) => (data.to_vec(), false),
            (None, Some(digest)) => (digest.clone(), true),
            _ => {
                let why = "one of Data and Digested Data is needed";
                return Err((ResultReason::InvalidField, why.into()));
            }
        };
        let algorithm = self.object(&id)?.object.key_block();
        let algorithm = algorithm.and_then(|block| block.cryptographic_algorithm);
        if algorithm.is_some_and(|algorithm| algorithm == CryptographicAlgorithm::MlDsa65) {
            return self.pq_sign(fields, version);
        }
        let key = PKey::private_key_from_der(&bytes).map_err(refused)?;
        self.digests_signed += usize::from(digested);
        let data = match self.hashes_again || (digested && self.hashes_digests_again) {
            true => openssl::sha::sha256(&data).to_vec(),
            false => data,
        };
        let asked = request.cryptographic_parameters.unwrap_or_default();
        let mut signature = signature(&key, &asked, &data, digested)?;
        if self.ecdsa_as_two_numbers && key.id() == Id::EC {
            let der = EcdsaSig::from_der(&signature).map_err(refused)?;
            let size = key.bits().div_ceil(8) as i32;
            signature = der.r().to_vec_padded(size).map_err(refused)?;
            signature.extend(der.s().to_vec_padded(size).map_err(refused)?);
        }
        if self.strips_zeros && key.id() == Id::RSA {
            let zeros = signature.iter().take_while(|byte| **byte == 0).count();
            self.stripped += usize::from(zeros > 0);
            signature.drain(..zeros);
        }
        let response = SignResponse {
            signature_data: Some(signature),
            unique_identifier: Some(id.into()),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    pub(super) fn jose_signature_verify(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = SignatureVerifyRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        let algorithm = self.object(&id)?.object.key_block();
        let algorithm = algorithm.and_then(|block| block.cryptographic_algorithm);
        if algorithm.is_some_and(|algorithm| algorithm == CryptographicAlgorithm::MlDsa65) {
            return self.pq_signature_verify(fields, version);
        }
        let bytes = self.usable(&id, CryptographicUsageMask::VERIFY)?;
        let key = PKey::public_key_from_der(&bytes).map_err(refused)?;
        let (data, digested) = match (request.data, request.digested_data) {
            (Some(Data::Bytes(data)), None) => (data.to_vec(), false),
            (None, Some(digest)) => (digest, true),
            _ => return Err(refused("one of Data and Digested Data is needed")),
        };
        let mut asked = request.cryptographic_parameters.unwrap_or_default();
        asked.salt_length = asked.salt_length.or(real::ANY_SALT);
        let signed = request.signature_data.unwrap_or_default();
        let validity = match verifies(&key, &asked, &data, digested, &signed)? {
            true => ValidityIndicator::Valid,
            false => ValidityIndicator::Invalid,
        };
        let response = SignatureVerifyResponse {
            unique_identifier: Some(id.into()),
            validity_indicator: Some(validity.into()),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    /// Encrypt with a public key of RSA and RSA-OAEP; of another key, what
    /// the server does without `signs_tokens`.
    pub(super) fn jose_encrypt(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = EncryptRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        if !matches!(self.object(&id)?.object, ManagedObject::PublicKey(_)) {
            return self.encrypt(fields, version);
        }
        let public = self.usable(&id, CryptographicUsageMask::ENCRYPT)?;
        let asked = request.cryptographic_parameters.unwrap_or_default();
        let Some(Data::Bytes(data)) = &request.data else {
            return Err((ResultReason::InvalidField, "no Data".into()));
        };
        let response = EncryptResponse {
            unique_identifier: Some(id.into()),
            data: Some(Secret::new(wrapping::with_rsa(&public, &asked, data)?)),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    /// Decrypt with a private key of RSA and RSA-OAEP; of another key, what
    /// the server does without `signs_tokens`.
    pub(super) fn jose_decrypt(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = DecryptRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        if !matches!(self.object(&id)?.object, ManagedObject::PrivateKey(_)) {
            return self.decrypt(fields, version);
        }
        let bytes = self.usable(&id, CryptographicUsageMask::DECRYPT)?;
        let asked = request.cryptographic_parameters.unwrap_or_default();
        let hash = asked.hashing_algorithm.and_then(|hash| hash.known());
        // KMIP 2.1 §4.16: without a mask hash, it is SHA-1.
        let mask = asked.mask_generator_hashing_algorithm;
        let mask = mask.map_or(Some(HashingAlgorithm::Sha1), |hash| hash.known());
        let (Some(Data::Bytes(data)), Some(hash), Some(mask)) = (&request.data, hash, mask) else {
            return Err((ResultReason::InvalidField, "not enough to decrypt".into()));
        };
        if asked.padding_method != Some(PaddingMethod::Oaep.into()) {
            return Err(refused("only RSA-OAEP"));
        }
        let decrypt = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
            let key = PKey::private_key_from_der(&bytes)?;
            let mut context = PkeyCtx::new(&key)?;
            context.decrypt_init()?;
            context.set_rsa_padding(Padding::PKCS1_OAEP)?;
            context.set_rsa_oaep_md(md(hash))?;
            context.set_rsa_mgf1_md(md(mask))?;
            let mut plain = Vec::new();
            context.decrypt_to_vec(data, &mut plain)?;
            Ok(plain)
        };
        let response = DecryptResponse {
            unique_identifier: Some(id.into()),
            data: Some(Secret::new(decrypt().map_err(refused)?)),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }
}
