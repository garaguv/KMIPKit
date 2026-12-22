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
    PaddingMethod, RecommendedCurve,
};
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer};

use super::*;

fn refused(message: impl ToString) -> Failure {
    (ResultReason::CryptographicFailure, message.to_string())
}

fn digest(hash: HashingAlgorithm) -> MessageDigest {
    match hash {
        HashingAlgorithm::Sha1 => MessageDigest::sha1(),
        HashingAlgorithm::Sha256 => MessageDigest::sha256(),
        HashingAlgorithm::Sha384 => MessageDigest::sha384(),
        HashingAlgorithm::Sha512 => MessageDigest::sha512(),
        other => panic!("no test signs with {other:?}"),
    }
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
) -> Result<Vec<u8>, Failure> {
    if key.id() != Id::RSA && key.id() != Id::EC {
        return Signer::new_without_digest(key)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(data))
            .map_err(refused);
    }
    let mut hash = asked.hashing_algorithm.and_then(|hash| hash.known());
    let mut padding = asked.padding_method.and_then(|padding| padding.known());
    let named = asked.digital_signature_algorithm;
    if let Some(named) = named.and_then(|named| named.known()) {
        let said = said_by(named).ok_or_else(|| refused("not an algorithm of a token"))?;
        if hash.is_some_and(|hash| hash != said.0) || (padding.is_some() && padding != said.1) {
            return Err(refused(
                "the Cryptographic Parameters contradict each other",
            ));
        }
        (hash, padding) = (Some(said.0), said.1);
    }
    let hash = hash.ok_or_else(|| refused("no Hashing Algorithm"))?;
    let mask = asked.mask_generator_hashing_algorithm;
    let mask = mask.map_or(Some(HashingAlgorithm::Sha1), |hash| hash.known());
    let sign = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
        let mut signer = Signer::new(digest(hash), key)?;
        if key.id() == Id::RSA {
            if padding == Some(PaddingMethod::Pss) {
                signer.set_rsa_padding(Padding::PKCS1_PSS)?;
                signer
                    .set_rsa_pss_saltlen(RsaPssSaltlen::custom(asked.salt_length.unwrap_or(20)))?;
                signer.set_rsa_mgf1_md(digest(mask.expect("a hash of KMIP")))?;
            } else {
                signer.set_rsa_padding(Padding::PKCS1)?;
            }
        }
        signer.sign_oneshot_to_vec(data)
    };
    sign().map_err(refused)
}

impl FakeServer {
    pub(super) fn jose_create_key_pair(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = CreateKeyPairRequest::decode(fields, version).map_err(invalid)?;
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
        let public = key.public_key_to_der().map_err(refused)?;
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
        let Some(Data::Bytes(data)) = &request.data else {
            return Err((ResultReason::InvalidField, "the Data is missing".into()));
        };
        let algorithm = self.object(&id)?.object.key_block();
        let algorithm = algorithm.and_then(|block| block.cryptographic_algorithm);
        if algorithm.is_some_and(|algorithm| algorithm == CryptographicAlgorithm::MlDsa65) {
            return self.pq_sign(fields, version);
        }
        let key = PKey::private_key_from_pkcs8(&bytes).map_err(refused)?;
        let mut data = data.to_vec();
        if self.hashes_again {
            data = openssl::sha::sha256(&data).to_vec();
        }
        let asked = request.cryptographic_parameters.unwrap_or_default();
        let mut signature = signature(&key, &asked, &data)?;
        if self.ecdsa_as_two_numbers && key.id() == Id::EC {
            let der = EcdsaSig::from_der(&signature).map_err(refused)?;
            let size = key.bits().div_ceil(8) as i32;
            signature = der.r().to_vec_padded(size).map_err(refused)?;
            signature.extend(der.s().to_vec_padded(size).map_err(refused)?);
        }
        let response = SignResponse {
            signature_data: Some(signature),
            unique_identifier: Some(id.into()),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }
}
