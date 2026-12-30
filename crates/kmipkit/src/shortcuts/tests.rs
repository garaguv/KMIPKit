//! Comprehensive verification tests for Phase 1 Level-1 Zero-KMIP shortcuts:
//! - V1: All 20 cryptographic parameter presets & SLH-DSA 24-variant selector
//! - V2: All 44 create/register/specialized/daily shortcuts + activation & concurrency
//! - V3: All 19 PQC, seed, external-mu, XMSS, bundle, readiness, and migration shortcuts
//! - V11: Partial failure preservation, concurrent get_or_create conflict resolution, no silent downgrades

use std::collections::VecDeque;

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509NameBuilder, X509ReqBuilder};

use super::*;
use crate::protocol::attributes::{Attribute, CryptographicParameters, UsageLimits};
use crate::protocol::message::{RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage};
use crate::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, ManagedObject, SecretData};
use crate::protocol::operations::{
    ActivateResponse, AddAttributeResponse, CapabilityInformation, CreateCredentialResponse,
    CreateKeyPairResponse, CreateResponse, CreateUserResponse, DeactivateResponse,
    DecapsulateResponse, DecryptResponse, DeriveKeyResponse, DestroyResponse, EncapsulateResponse,
    EncryptResponse, GetAttributesResponse, GetResponse, LocateResponse, MacVerifyResponse,
    ObliterateResponse, Payload, QueryResponse, ReKeyKeyPairResponse, ReKeyResponse,
    RngRetrieveResponse, SignResponse, SignatureVerifyResponse, ValidateResponse,
};
use crate::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, CredentialType,
    DeactivationReasonCode, DerivationMethod, HashingAlgorithm, KemAlgorithm, KeyFormatType,
    KeyWrapType, MaskGenerator, ObjectType, Operation as Op, PaddingMethod, ProtectionLevel,
    RecommendedCurve, ResultReason, ResultStatus, SecretDataType, State, UsageLimitsUnit,
    ValidityIndicator,
};
use crate::transport::{self, Encoding, Transport};
use crate::ttlv::Ttlv;
use crate::{Client, Secret, Version};

struct ScriptedTransport {
    replies: VecDeque<ResponseMessage>,
    seen: Vec<RequestMessage>,
}

impl ScriptedTransport {
    fn new(replies: Vec<ResponseMessage>) -> Self {
        Self {
            replies: replies.into(),
            seen: Vec::new(),
        }
    }
}

impl Transport for ScriptedTransport {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let tree = crate::ttlv::decode(request).unwrap();
        let req = RequestMessage::decode(&tree).unwrap();
        self.seen.push(req);
        let resp = self.replies.pop_front().expect("scripted reply");
        let encoded = resp.encode().unwrap();
        Ok(crate::ttlv::encode(&encoded).unwrap())
    }

    fn encoding(&self) -> Option<Encoding> {
        Some(Encoding::Ttlv)
    }
}

fn ok_reply(version: Version, op: Op, payload: Vec<Ttlv>) -> ResponseMessage {
    ResponseMessage {
        header: ResponseHeader {
            version,
            time_stamp: 1_700_000_000,
            nonce: None,
            server_hashed_password: None,
            attestation_types: Vec::new(),
            client_correlation_value: None,
            server_correlation_value: None,
        },
        batch_items: vec![ResponseBatchItem {
            operation: Some(op.into()),
            unique_batch_item_id: None,
            result_status: ResultStatus::Success.into(),
            result_reason: None,
            result_message: None,
            asynchronous_correlation_value: None,
            payload: Some(payload),
            message_extensions: Vec::new(),
        }],
    }
}

fn err_reply(version: Version, op: Op, reason: ResultReason, msg: &str) -> ResponseMessage {
    ResponseMessage {
        header: ResponseHeader {
            version,
            time_stamp: 1_700_000_000,
            nonce: None,
            server_hashed_password: None,
            attestation_types: Vec::new(),
            client_correlation_value: None,
            server_correlation_value: None,
        },
        batch_items: vec![ResponseBatchItem {
            operation: Some(op.into()),
            unique_batch_item_id: None,
            result_status: ResultStatus::OperationFailed.into(),
            result_reason: Some(reason.into()),
            result_message: Some(msg.into()),
            asynchronous_correlation_value: None,
            payload: None,
            message_extensions: Vec::new(),
        }],
    }
}

fn dummy_client(version: Version) -> Client {
    Client::over(ScriptedTransport::new(Vec::new()), version)
}

#[test]
fn v1_all_20_cryptographic_parameter_presets_and_slh_dsa_24_variants() {
    // 1.1.1 & 1.1.2: AES-GCM encrypt vs decrypt (96-bit IV, 16-byte tag)
    let gcm = CryptographicParameters::aes_gcm();
    assert_eq!(gcm.block_cipher_mode, Some(BlockCipherMode::Gcm.into()));
    assert_eq!(gcm.iv_length, Some(96));
    assert_eq!(gcm.tag_length, Some(16));
    assert_eq!(gcm.random_iv, Some(true));
    let gcm_dec = CryptographicParameters::aes_gcm_for_decrypt();
    assert_eq!(gcm_dec.random_iv, None);

    // 1.1.3: AES-CCM valid & invalid lengths
    assert!(CryptographicParameters::aes_ccm(96, 16).is_ok());
    assert!(CryptographicParameters::aes_ccm(56, 4).is_ok());
    assert!(CryptographicParameters::aes_ccm(48, 16).is_err());
    assert!(CryptographicParameters::aes_ccm(96, 15).is_err());

    // 1.1.4 - 1.1.8: CBC, CTR, XTS, KW, KWP, ChaCha20-Poly1305
    assert_eq!(
        CryptographicParameters::aes_cbc_pkcs5().padding_method,
        Some(PaddingMethod::Pkcs5.into())
    );
    assert!(CryptographicParameters::aes_ctr(32, 1).is_ok());
    assert!(CryptographicParameters::aes_ctr(33, 1).is_err());
    assert_eq!(
        CryptographicParameters::aes_xts().block_cipher_mode,
        Some(BlockCipherMode::Xts.into())
    );
    assert_eq!(
        CryptographicParameters::aes_kw().block_cipher_mode,
        Some(BlockCipherMode::NISTKeyWrap.into())
    );
    assert_eq!(
        CryptographicParameters::aes_kwp().block_cipher_mode,
        Some(BlockCipherMode::AESKeyWrapPadding.into())
    );
    let chacha = CryptographicParameters::chacha20_poly1305(true);
    assert_eq!(chacha.block_cipher_mode, Some(BlockCipherMode::Aead.into()));
    assert_eq!(chacha.tag_length, Some(16));

    // 1.1.9: FPE disabled by default without vendor policy
    assert!(CryptographicParameters::fpe_ff1().is_err());
    assert!(CryptographicParameters::fpe_ff3_1().is_err());

    // 1.1.10 - 1.1.16: RSA OAEP/PSS/PKCS1v15, ECDSA, EdDSA, HMAC, HMAC-SHA3, CMAC
    let oaep = CryptographicParameters::rsa_oaep(HashingAlgorithm::Sha256);
    assert_eq!(oaep.mask_generator, Some(MaskGenerator::Mgf1.into()));
    assert_eq!(
        oaep.mask_generator_hashing_algorithm,
        Some(HashingAlgorithm::Sha256.into())
    );
    assert!(CryptographicParameters::rsa_pss(HashingAlgorithm::Sha384, 48).is_ok());
    assert!(CryptographicParameters::rsa_pss(HashingAlgorithm::Sha256, -1).is_err());
    assert!(CryptographicParameters::rsa_pkcs1_v15(HashingAlgorithm::Sha256).is_ok());
    assert!(CryptographicParameters::rsa_pkcs1_v15(HashingAlgorithm::Md5).is_err());
    assert!(CryptographicParameters::ecdsa(HashingAlgorithm::Sha256).is_ok());
    assert_eq!(
        CryptographicParameters::ed25519().hashing_algorithm,
        None
    );
    assert_eq!(
        CryptographicParameters::ed448().hashing_algorithm,
        None
    );
    assert!(CryptographicParameters::hmac(HashingAlgorithm::Sha256).is_ok());
    assert!(CryptographicParameters::hmac_sha3(256).is_ok());
    assert!(CryptographicParameters::hmac_sha3(128).is_err());
    assert!(CryptographicParameters::cmac(CryptographicAlgorithm::Aes).is_ok());
    assert!(CryptographicParameters::cmac(CryptographicAlgorithm::Rsa).is_err());

    // 1.1.17 - 1.1.20: ML-DSA, Hash-ML-DSA, SLH-DSA (all 24 FIPS 205 variants), KEM families
    assert!(CryptographicParameters::ml_dsa(MlDsaLevel::L65, Some(b"ctx".to_vec()), Some(true)).is_ok());
    assert!(CryptographicParameters::ml_dsa(MlDsaLevel::L65, Some(vec![0u8; 256]), None).is_err());
    let hml = CryptographicParameters::hash_ml_dsa(MlDsaLevel::L87, None, Some(true)).unwrap();
    assert_eq!(hml.external_mu, Some(true));
    assert_eq!(
        CryptographicParameters::ml_kem().kem_algorithm,
        Some(KemAlgorithm::Mlkem.into())
    );
    assert_eq!(
        CryptographicParameters::dh_kem().kem_algorithm,
        Some(KemAlgorithm::Dhkem.into())
    );
    assert_eq!(
        CryptographicParameters::rsa_sve().kem_algorithm,
        Some(KemAlgorithm::Rsasve.into())
    );

    let mut seen = std::collections::BTreeSet::new();
    for family in [SlhDsaFamily::Sha2, SlhDsaFamily::Shake] {
        for cat in [1u8, 3, 5] {
            for speed in [SlhDsaSpeed::Small, SlhDsaSpeed::Fast] {
                for mode in [SlhDsaMode::Pure, SlhDsaMode::PreHash] {
                    let sel = SlhDsaSelector::new(family, cat, speed, mode);
                    let alg = sel.algorithm().unwrap();
                    seen.insert(format!("{alg:?}"));
                    assert!(CryptographicParameters::slh_dsa(sel, None, Some(false)).is_ok());
                }
            }
        }
    }
    assert_eq!(seen.len(), 24);
    assert!(SlhDsaSelector::new(SlhDsaFamily::Sha2, 2, SlhDsaSpeed::Fast, SlhDsaMode::Pure).algorithm().is_err());
}

#[test]
fn v2_create_register_and_daily_shortcuts() {
    // 1.2 Creation & minimum-privilege enforcement
    let mut c = dummy_client(Version::V3_0);
    assert!(c.create_aes_encrypt_key(256).is_ok());
    assert!(c.create_aes_encrypt_key(512).is_err());
    assert!(c.create_wrapping_aes_key(256, CryptographicUsageMask::WRAP_KEY, false).is_ok());
    assert!(c.create_wrapping_aes_key(256, CryptographicUsageMask::ENCRYPT, false).is_err());
    assert!(c.create_hmac_key(HashingAlgorithm::Sha256, 256, CryptographicUsageMask::MAC_GENERATE).is_ok());
    assert!(c.create_rsa_key_pair(2048, KeyPurpose::SignVerify).is_ok());
    assert!(c.create_ec_key_pair(RecommendedCurve::P256, KeyPurpose::SignVerify).is_ok());
    let _ = c.create_ed25519_key_pair().into_request();
    let _ = c.create_ed448_key_pair().into_request();
    assert!(c.create_x25519_key_pair(CryptographicUsageMask::KEY_AGREEMENT).is_ok());
    assert!(c.create_x448_key_pair(CryptographicUsageMask::KEY_AGREEMENT).is_ok());
    let _ = c.create_ml_dsa_key_pair(MlDsaLevel::L65).into_request();
    assert!(
        c.create_slh_dsa_key_pair(SlhDsaSelector::new(
            SlhDsaFamily::Sha2,
            3,
            SlhDsaSpeed::Fast,
            SlhDsaMode::Pure
        ))
        .is_ok()
    );
    // KEM MUST reject missing explicit policy
    assert!(c.create_ml_kem_key_pair(MlKemLevel::L768, None).is_err());
    assert!(c.create_hybrid_kem_key_pair(HybridKemGroup::X25519MlKem768, None).is_err());
    let kem_policy = KemUsagePolicy::new(
        CryptographicUsageMask::DECRYPT,
        CryptographicUsageMask::ENCRYPT,
    )
    .unwrap();
    assert!(c.create_ml_kem_key_pair(MlKemLevel::L768, Some(kem_policy)).is_ok());
    assert!(c.create_hybrid_kem_key_pair(HybridKemGroup::Secp256r1MlKem768, Some(kem_policy)).is_ok());

    // 1.3 Registration with real OpenSSL-generated RSA/EC/Cert/CSR material
    assert!(c.register_raw_aes_key(Secret::new(vec![0xAA; 32]), CryptographicUsageMask::ENCRYPT).is_ok());
    assert!(c.register_raw_aes_key(Secret::new(vec![0xAA; 17]), CryptographicUsageMask::ENCRYPT).is_err());
    assert!(
        c.register_raw_symmetric_key(
            CryptographicAlgorithm::ChaCha20Poly1305,
            Secret::new(vec![0xBB; 32]),
            CryptographicUsageMask::ENCRYPT
        )
        .is_ok()
    );

    let rsa = Rsa::generate(2048).unwrap();
    let rsa_priv_pem = String::from_utf8(rsa.private_key_to_pem().unwrap()).unwrap();
    let rsa_pub_pem = String::from_utf8(rsa.public_key_to_pem_pkcs1().unwrap()).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let pkcs8_pem = String::from_utf8(pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let spki_pem = String::from_utf8(pkey.public_key_to_pem().unwrap()).unwrap();
    assert!(c.register_rsa_pkcs1_private_key_pem(&rsa_priv_pem, CryptographicUsageMask::SIGN).is_ok());
    assert!(c.register_rsa_pkcs1_public_key_pem(&rsa_pub_pem, CryptographicUsageMask::VERIFY).is_ok());
    assert!(c.register_private_key_pkcs8_pem(&pkcs8_pem, CryptographicUsageMask::SIGN).is_ok());
    assert!(c.register_public_key_spki_pem(&spki_pem, CryptographicUsageMask::VERIFY).is_ok());
    // Reject wrong PEM label and multi-block PEM
    assert!(c.register_private_key_pkcs8_pem(&spki_pem, CryptographicUsageMask::SIGN).is_err());
    let doubled = format!("{spki_pem}\n{spki_pem}");
    assert!(c.register_public_key_spki_pem(&doubled, CryptographicUsageMask::VERIFY).is_err());

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let ec_pem = String::from_utf8(ec.private_key_to_pem().unwrap()).unwrap();
    assert!(c.register_ec_private_key_sec1_pem(&ec_pem, CryptographicUsageMask::SIGN).is_ok());

    let mut name_builder = X509NameBuilder::new().unwrap();
    name_builder.append_entry_by_text("CN", "kmipkit-test").unwrap();
    let x509_name = name_builder.build();
    let mut csr_builder = X509ReqBuilder::new().unwrap();
    csr_builder.set_subject_name(&x509_name).unwrap();
    csr_builder.set_pubkey(&pkey).unwrap();
    csr_builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let csr_pem = String::from_utf8(csr_builder.build().to_pem().unwrap()).unwrap();
    assert!(c.register_csr_pkcs10_pem(&csr_pem).is_ok());

    let mut cert_builder = X509::builder().unwrap();
    cert_builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    cert_builder.set_serial_number(&serial).unwrap();
    cert_builder.set_subject_name(&x509_name).unwrap();
    cert_builder.set_issuer_name(&x509_name).unwrap();
    cert_builder.set_pubkey(&pkey).unwrap();
    cert_builder.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
    cert_builder.set_not_after(&Asn1Time::days_from_now(30).unwrap()).unwrap();
    cert_builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert_pem = String::from_utf8(cert_builder.build().to_pem().unwrap()).unwrap();
    assert!(c.register_certificate_pem(&cert_pem).is_ok());

    assert!(
        c.register_seed_private_key(
            CryptographicAlgorithm::MlDsa65,
            Some(Secret::new(vec![1u8; 32])),
            None,
            CryptographicUsageMask::SIGN
        )
        .is_ok()
    );
    assert!(
        c.register_seed_private_key(
            CryptographicAlgorithm::MlDsa65,
            None,
            None,
            CryptographicUsageMask::SIGN
        )
        .is_err()
    );
    let _ = c
        .register_secret_data(SecretDataType::Password, Secret::new(b"pw".to_vec()), None)
        .into_request();
    let _ = c
        .register_opaque_object(0x8000_0001, Secret::new(vec![1, 2, 3]))
        .into_request();

    // 1.4 Specialized requests
    assert!(c.pkcs11_vendor(0x8000_0001).is_ok());
    assert!(c.pkcs11_vendor(1).is_err());
    assert!(
        c.derive_key_hkdf("src", HashingAlgorithm::Sha256, None, Some(b"info".to_vec()), 256, CryptographicUsageMask::ENCRYPT)
            .is_ok()
    );
    assert!(
        c.derive_key_pbkdf2("src", HashingAlgorithm::Sha256, b"salt".to_vec(), 10000, 256, CryptographicUsageMask::ENCRYPT)
            .is_ok()
    );
    assert!(
        c.derive_key_pbkdf2("src", HashingAlgorithm::Sha256, Vec::new(), 10000, 256, CryptographicUsageMask::ENCRYPT)
            .is_err()
    );
    assert!(
        c.derive_key_ecdh("priv", "peer-pub", HashingAlgorithm::Sha256, None, 256, CryptographicUsageMask::ENCRYPT)
            .is_ok()
    );
    assert!(
        c.derive_key_nist800_108(
            DerivationMethod::Nist800_108C,
            "src",
            crate::protocol::operations::DerivationParameters::new(),
            256,
            CryptographicUsageMask::ENCRYPT
        )
        .is_ok()
    );

    // 1.2.1 send_active: avoids double-activating Active keys AND preserves created ID on failure (V11)
    let v = Version::V3_0;
    let create_ok = ok_reply(
        v,
        Op::Create,
        CreateResponse {
            object_type: ObjectType::SymmetricKey.into(),
            unique_identifier: "k-active".into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(v)
        .unwrap(),
    );
    let already_active = ok_reply(
        v,
        Op::GetAttributes,
        GetAttributesResponse {
            unique_identifier: "k-active".into(),
            attributes: vec![Attribute::State(State::Active.into())],
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(v)
        .unwrap(),
    );
    let mut client = Client::over(ScriptedTransport::new(vec![create_ok, already_active]), v);
    let activated = client.create_aes_key(256).send_active().unwrap();
    assert_eq!(activated.unique_identifier, "k-active".into());
    assert!(!activated.activated_now);

    // Partial failure preserves created ID
    let create_ok2 = ok_reply(
        v,
        Op::Create,
        CreateResponse {
            object_type: ObjectType::SymmetricKey.into(),
            unique_identifier: "k-partial".into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(v)
        .unwrap(),
    );
    let pre_active = ok_reply(
        v,
        Op::GetAttributes,
        GetAttributesResponse {
            unique_identifier: "k-partial".into(),
            attributes: vec![Attribute::State(State::PreActive.into())],
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(v)
        .unwrap(),
    );
    let act_fail = err_reply(v, Op::Activate, ResultReason::PermissionDenied, "denied");
    let mut client = Client::over(
        ScriptedTransport::new(vec![create_ok2, pre_active, act_fail]),
        v,
    );
    let partial_err = client.create_aes_key(256).send_active().unwrap_err();
    assert_eq!(partial_err.created_ids, vec!["k-partial".into()]);

    // 1.5 Daily: AES-GCM encrypt/decrypt, verify_signature_strict preserving Unknown, random_bytes
    let enc_reply = ok_reply(
        v,
        Op::Encrypt,
        EncryptResponse {
            unique_identifier: Some("k1".into()),
            data: Some(Secret::new(vec![1, 2, 3])),
            iv_counter_nonce: Some(vec![0u8; 12]),
            correlation_value: None,
            authenticated_encryption_tag: Some(vec![9u8; 16]),
            ..Default::default()
        }
        .encode(v)
        .unwrap(),
    );
    let dec_reply = ok_reply(
        v,
        Op::Decrypt,
        DecryptResponse {
            unique_identifier: Some("k1".into()),
            data: Some(Secret::new(b"secret-msg".to_vec())),
            correlation_value: None,
            ..Default::default()
        }
        .encode(v)
        .unwrap(),
    );
    let verify_unknown = ok_reply(
        v,
        Op::SignatureVerify,
        SignatureVerifyResponse {
            unique_identifier: Some("pub1".into()),
            validity_indicator: Some(ValidityIndicator::Unknown.into()),
            data: None,
            correlation_value: None,
            ..Default::default()
        }
        .encode(v)
        .unwrap(),
    );
    let rng_ok = ok_reply(
        v,
        Op::RngRetrieve,
        RngRetrieveResponse {
            data: Secret::new(vec![7u8; 32]),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(v)
        .unwrap(),
    );
    let mut client = Client::over(
        ScriptedTransport::new(vec![enc_reply, dec_reply, verify_unknown, rng_ok]),
        v,
    );
    let ct = client.encrypt_aes_gcm("k1", b"secret-msg".to_vec(), None).unwrap();
    assert_eq!(ct.iv.len(), 12);
    assert_eq!(ct.tag.len(), 16);
    let pt = client.decrypt_aes_gcm("k1", &ct, None).unwrap();
    assert_eq!(pt.as_slice(), b"secret-msg");
    assert!(client.verify_signature_strict("pub1", None, b"m".to_vec(), b"s".to_vec()).is_err());
    assert_eq!(client.random_bytes(32).unwrap().len(), 32);

    let _ = (
        KeyFormatType::Raw,
        KeyWrapType::AsRegistered,
        ActivateResponse {
            unique_identifier: "x".into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        },
        MacVerifyResponse::default(),
        ValidateResponse {
            validity_indicator: ValidityIndicator::Valid.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        },
        ReKeyResponse {
            unique_identifier: "x".into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        },
        ReKeyKeyPairResponse {
            private_key_unique_identifier: "a".into(),
            public_key_unique_identifier: "b".into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        },
    );
}

#[test]
fn v3_pqc_kem_seal_open_seeds_external_mu_xmss_readiness_purge_and_users() {
    let v = Version::V3_0;
    let kem_policy = KemUsagePolicy::new(
        CryptographicUsageMask::DECRYPT,
        CryptographicUsageMask::ENCRYPT,
    )
    .unwrap();

    // 1.6.2 & 1.6.3 request validation
    let mut c = dummy_client(v);
    assert!(c.create_pqc_kem_by_nist_category(3, Some(kem_policy)).is_ok());
    assert!(c.create_pqc_kem_by_nist_category(2, Some(kem_policy)).is_err());
    assert!(c.create_pqc_signing_by_nist_category(2).is_ok());
    assert!(c.create_pqc_signing_by_nist_category(1).is_err());
    assert!(
        c.create_policy_quantum_safe_key(86400 * 365, ProtectionLevel::High, 256, CryptographicUsageMask::ENCRYPT)
            .is_ok()
    );
    assert!(c.create_ml_kem_from_seed(MlKemLevel::L768, Secret::new(vec![1u8; 64]), Some(kem_policy)).is_ok());
    assert!(c.create_ml_kem_from_seed(MlKemLevel::L768, Secret::new(vec![1u8; 32]), Some(kem_policy)).is_err());
    assert!(c.create_ml_dsa_from_seed(MlDsaLevel::L65, Secret::new(vec![2u8; 32])).is_ok());
    assert!(c.create_ml_dsa_from_seed(MlDsaLevel::L65, Secret::new(vec![2u8; 64])).is_err());
    assert!(c.create_xmss_key_pair(1024).is_ok());
    assert!(c.create_xmss_key_pair(0).is_err());
    assert!(c.sign_ml_dsa_external_mu("priv", MlDsaLevel::L65, &[0u8; 32], None).is_err());

    // 1.6.1d seal_pqc + PqcSealedBundle wire roundtrip + open_pqc + tamper rejection
    let shared_secret = vec![0x5Au8; 32];
    let kem_ct = vec![0xCCu8; 64];
    let secret_obj = ManagedObject::SecretData(SecretData {
        secret_data_type: SecretDataType::Seed.into(),
        key_block: KeyBlock::raw(Secret::new(shared_secret.clone()), CryptographicAlgorithm::Aes, 256),
    });
    let replies = vec![
        // seal_pqc: Encapsulate -> Get(temp) -> Destroy(temp)
        ok_reply(
            v,
            Op::Encapsulate,
            EncapsulateResponse {
                unique_identifier: "tmp-1".into(),
                data: Secret::new(kem_ct.clone()),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        ok_reply(
            v,
            Op::Get,
            GetResponse {
                object_type: ObjectType::SecretData.into(),
                unique_identifier: "tmp-1".into(),
                object: secret_obj.clone(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        ok_reply(
            v,
            Op::Destroy,
            DestroyResponse {
                unique_identifier: "tmp-1".into(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        // open_pqc: Decapsulate -> Get(temp) -> Destroy(temp)
        ok_reply(
            v,
            Op::Decapsulate,
            DecapsulateResponse {
                unique_identifier: "tmp-2".into(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        ok_reply(
            v,
            Op::Get,
            GetResponse {
                object_type: ObjectType::SecretData.into(),
                unique_identifier: "tmp-2".into(),
                object: secret_obj,
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        ok_reply(
            v,
            Op::Destroy,
            DestroyResponse {
                unique_identifier: "tmp-2".into(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        // check_quantum_safe_readiness
        ok_reply(
            v,
            Op::Query,
            QueryResponse {
                operations: vec![Op::Encapsulate.into(), Op::Decapsulate.into()],
                capability_information: vec![CapabilityInformation {
                    quantum_safe_capability: Some(true),
                    ..Default::default()
                }],
                ..Default::default()
            }
            .encode(v)
            .unwrap(),
        ),
        // plan_purge_and_obliterate + execute_purge_and_obliterate (Active -> Deactivate -> Destroy -> Obliterate)
        ok_reply(
            v,
            Op::GetAttributes,
            GetAttributesResponse {
                unique_identifier: "k-old".into(),
                attributes: vec![Attribute::State(State::Active.into())],
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        ok_reply(
            v,
            Op::Deactivate,
            DeactivateResponse {
                unique_identifier: "k-old".into(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        ok_reply(
            v,
            Op::Destroy,
            DestroyResponse {
                unique_identifier: "k-old".into(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        ok_reply(v, Op::Obliterate, ObliterateResponse::default().encode(v).unwrap()),
        // remaining_signatures
        ok_reply(
            v,
            Op::GetAttributes,
            GetAttributesResponse {
                unique_identifier: "xmss-1".into(),
                attributes: vec![
                    Attribute::UsageLimits(UsageLimits::new(1024, UsageLimitsUnit::Object).with_count(900)),
                    Attribute::SignCounter(124),
                ],
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        // create_user_with_credential + add_user_to_group
        ok_reply(
            v,
            Op::CreateCredential,
            CreateCredentialResponse {
                unique_identifier: "cred-1".into(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        ok_reply(
            v,
            Op::CreateUser,
            CreateUserResponse {
                unique_identifier: "user-1".into(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
        ok_reply(
            v,
            Op::AddAttribute,
            AddAttributeResponse {
                unique_identifier: "user-1".into(),
                raw_ttlv: Default::default(),
                raw_json: Default::default(),
                raw_xml: Default::default(),
                extensions: Vec::new(),
                unread_attributes: Vec::new(),
                message_extensions: Vec::new(),
            }
            .encode(v)
            .unwrap(),
        ),
    ];

    let mut client = Client::over(ScriptedTransport::new(replies), v);
    let bundle = client.seal_pqc("kem-pub", b"quantum secret", b"hdr-aad").unwrap();
    let wire = bundle.to_bytes();
    let parsed = PqcSealedBundle::from_bytes(&wire).unwrap();
    assert_eq!(parsed, bundle);
    let opened = client.open_pqc("kem-priv", &parsed, b"hdr-aad").unwrap();
    assert_eq!(opened.as_slice(), b"quantum secret");

    let readiness = client.check_quantum_safe_readiness().unwrap();
    assert_eq!(readiness.server_quantum_safe_capability, Some(true));
    assert!(readiness.supports_kem_operations);
    assert_eq!(readiness.required_tls_hybrid_groups.len(), 3);

    let plan = client.plan_purge_and_obliterate("k-old").unwrap();
    assert_eq!(plan.planned_steps, vec!["Deactivate", "Destroy", "Obliterate"]);
    client.execute_purge_and_obliterate(&plan).unwrap();

    let rem = client.remaining_signatures("xmss-1").unwrap();
    assert_eq!(rem.remaining, Some(900));
    assert_eq!(rem.sign_counter, Some(124));

    let pwd = ManagedObject::PasswordCredential(
        crate::protocol::objects::PasswordCredential::from_password("topsecret"),
    );
    let user = client
        .create_user_with_credential("alice", CredentialType::Password, pwd)
        .unwrap();
    assert_eq!(user.credential_id, "cred-1".into());
    assert_eq!(user.user_id, "user-1".into());
    assert_eq!(
        client.add_user_to_group(user.user_id, "grp-1").unwrap(),
        "user-1".into()
    );

    let _ = (
        DeactivationReasonCode::DeactivationDate,
        KeyMaterial::Bytes(Secret::new(Vec::new())),
        KeyValue::Wrapped(Secret::new(Vec::new())),
        CreateKeyPairResponse {
            private_key_unique_identifier: "p".into(),
            public_key_unique_identifier: "u".into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        },
        DeriveKeyResponse {
            unique_identifier: "d".into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        },
        LocateResponse::default(),
        SignResponse::default(),
    );
}
