//! What the fake server of the tests says that it does is what it does: the
//! tests of every binding and the verification programs run against it, and
//! these skip what *Query* does not list.

mod certificates;
mod fake;
mod servers;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use certificates::Certificates;
use fake::moving::Moves;
use fake::{FakeServer, Settings};
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, ManagedObject};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, Enumeration, HashingAlgorithm, Operation,
    PaddingMethod, RecommendedCurve, ResultReason, ValidityIndicator,
};
use kmipkit::{Client, Error, Version, ttlv};
use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey, PointConversionForm};
use openssl::nid::Nid;
use openssl::rsa::Rsa;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

/// Whether it has an answer of its own for `operation`, right or wrong.
fn answers(server: &mut FakeServer, operation: Operation, version: Version) -> bool {
    let message = RequestMessage::new(version, vec![RequestBatchItem::new(operation, vec![])]);
    let message = ttlv::encode(&message.encode().unwrap()).unwrap();
    let answer = ttlv::decode(&server.handle(&message)).unwrap();
    let answer = ResponseMessage::decode(&answer).unwrap();
    let said = answer.batch_items[0].result_message.as_deref();
    said != Some(format!("{} is not supported", operation.name()).as_str())
}

#[test]
fn query_lists_what_it_does() {
    let kinds: [fn(&mut FakeServer); 10] = [
        |_| (),
        |server| server.certifies = true,
        |server| server.issues = true,
        |server| server.signs = true,
        |server| server.computes = true,
        |server| server.signs_tokens = true,
        |server| server.post_quantum = true,
        |server| server.moves = Moves::ExportAndImport,
        |server| server.settings = Some(Settings::some()),
        |server| server.keeps = true,
    ];
    for version in [Version::V2_0, Version::V2_1, Version::V3_0] {
        for (kind, set) in kinds.iter().enumerate() {
            let mut server = FakeServer::new(&[version]);
            set(&mut server);
            let listed = server.does(version);
            for entry in Operation::ENTRIES {
                let operation = entry.item;
                if entry.versions.contains(version) {
                    let answers = answers(&mut server, operation, version);
                    let lists = listed.contains(&operation);
                    assert_eq!(lists, answers, "{operation:?}, {version}, kind {kind}");
                }
            }
        }
    }
}

/// A public key registered as a structure is given back in X.509, and is the same key.
#[test]
fn an_authority_gives_back_the_key_it_was_given() {
    let mut server = FakeServer::new(&[Version::V2_1]);
    server.issues = true;
    let mut client = Client::over(server, Version::V2_1);
    let mut structures = Vec::new();
    for (nid, curve) in [
        (Nid::X9_62_PRIME256V1, RecommendedCurve::P256),
        (Nid::SECP384R1, RecommendedCurve::P384),
        (Nid::SECP521R1, RecommendedCurve::P521),
    ] {
        let group = EcGroup::from_curve_name(nid).unwrap();
        let key = EcKey::generate(&group).unwrap();
        let mut context = BigNumContext::new().unwrap();
        let form = PointConversionForm::UNCOMPRESSED;
        let point = key.public_key().to_bytes(&group, form, &mut context);
        let material = KeyMaterial::TransparentEcPublicKey {
            recommended_curve: curve.into(),
            q_string: point.unwrap(),
        };
        structures.push((material, key.public_key_to_der().unwrap()));
    }
    let key = Rsa::generate(2048).unwrap();
    let material = KeyMaterial::TransparentRsaPublicKey {
        modulus: key.n().to_vec(),
        public_exponent: key.e().to_vec(),
    };
    structures.push((material, key.public_key_to_der().unwrap()));
    for (material, der) in structures {
        let mut block = KeyBlock::new(material.format().unwrap(), Vec::new());
        block.key_value = Some(KeyValue::Plain {
            key_material: material,
            attributes: Vec::new(),
        });
        let made = client.register(ManagedObject::PublicKey(block)).send();
        let got = client.get(&made.unwrap().unique_identifier).send().unwrap();
        assert_eq!(got.object.key_bytes(), Some(&der[..]));
    }
}

/// What a client asks for and cannot be is refused, and the server goes on.
#[test]
fn a_wrong_cipher_is_an_answer() {
    let mut server = FakeServer::new(&[Version::V2_1]);
    (server.computes, server.active_keys) = (true, true);
    let mut client = Client::over(server, Version::V2_1);
    let aes = CryptographicAlgorithm::Aes;
    let (cbc, gcm) = (BlockCipherMode::Cbc, BlockCipherMode::Gcm);
    let unsupported = Some(ResultReason::UnsupportedCryptographicParameters);
    let wrong = Some(ResultReason::InvalidField);
    for (algorithm, length, mode, iv, tag, refusal) in [
        // As long as a key of AES-192, which is not what it is.
        (
            CryptographicAlgorithm::TripleDes,
            192,
            cbc,
            8,
            None,
            unsupported,
        ),
        (
            CryptographicAlgorithm::TripleDes,
            192,
            cbc,
            16,
            None,
            unsupported,
        ),
        (aes, 192, cbc, 16, None, None),
        (aes, 256, cbc, 8, None, wrong),
        (aes, 256, cbc, 0, None, wrong),
        (aes, 256, gcm, 12, Some(16), None),
        (aes, 256, gcm, 8, Some(12), None),
        (aes, 256, gcm, 0, Some(16), wrong),
        (aes, 256, gcm, 1000, Some(16), wrong),
        (aes, 256, gcm, 12, Some(-1), wrong),
        (aes, 256, gcm, 12, Some(i32::MAX), wrong),
        (aes, 256, BlockCipherMode::Ctr, 16, None, wrong),
        (aes, 512, cbc, 16, None, wrong),
    ] {
        let what = format!("{algorithm:?} {length} {mode:?}, IV of {iv}, tag of {tag:?}");
        let key = client
            .create_symmetric_key(algorithm, length, KeyPurpose::Encrypt)
            .unwrap()
            .send();
        let key = key.unwrap().unique_identifier;
        let parameters = CryptographicParameters::default().with(|made| {
            made.block_cipher_mode = Some(mode.into());
            made.padding_method = (mode == cbc).then(|| PaddingMethod::Pkcs5.into());
            made.tag_length = tag;
        });
        let sent = client
            .encrypt(&key, b"some data".to_vec())
            .parameters(parameters.clone())
            .iv(vec![7; iv])
            .send();
        let opened = client
            .decrypt(&key, vec![1; 16])
            .parameters(parameters)
            .iv(vec![7; iv])
            .tag(vec![0; 16])
            .send();
        match (sent, opened, refusal) {
            (Ok(_), _, None) => {}
            (
                Err(Error::Server { reason: first, .. }),
                Err(Error::Server { reason: second, .. }),
                Some(refusal),
            ) => {
                assert_eq!(first, Some(refusal.into()), "{what}");
                assert_eq!(second, Some(refusal.into()), "{what}");
            }
            (sent, opened, _) => panic!("{what}: {sent:?}, {opened:?}"),
        }
    }
}

/// What is not said has the value KMIP gives it, or none: SHA-1 for the mask of
/// PSS (KMIP 2.1 §4.16), and no padding method for CBC.
#[test]
fn what_is_not_said_is_as_the_standard_says() {
    let mut server = FakeServer::new(&[Version::V2_1]);
    server.computes = true;
    server.active_keys = true;
    let mut client = Client::over(server, Version::V2_1);

    let triple = client
        .create_symmetric_key(CryptographicAlgorithm::TripleDes, 168, KeyPurpose::Encrypt)
        .unwrap();
    let triple = triple.send().unwrap().unique_identifier;
    let got = client.get(&triple).send().unwrap();
    assert_eq!(got.object.key_bytes().unwrap().len(), 24);

    let key = client
        .create_aes_key(256, KeyPurpose::Encrypt)
        .unwrap()
        .send()
        .unwrap()
        .unique_identifier;
    let cbc = CryptographicParameters::default()
        .with(|made| made.block_cipher_mode = Some(BlockCipherMode::Cbc.into()));
    let sent = client.encrypt(&key, vec![1; 16]).parameters(cbc);
    let sent = sent.iv(vec![7; 16]).send();
    assert!(matches!(sent, Err(Error::Server { .. })), "{sent:?}");

    let pair = client
        .create_key_pair(CryptographicAlgorithm::Rsa, 2048, KeyPurpose::Sign)
        .unwrap()
        .send()
        .unwrap();
    let pss = |mask: Option<HashingAlgorithm>| {
        CryptographicParameters::default().with(|made| {
            made.padding_method = Some(PaddingMethod::Pss.into());
            made.hashing_algorithm = Some(HashingAlgorithm::Sha256.into());
            made.mask_generator_hashing_algorithm = mask.map(Into::into);
            made.salt_length = Some(32);
        })
    };
    let signed = client.sign(&pair.private_key_unique_identifier, b"data".to_vec());
    let signature = signed.parameters(pss(None)).send().unwrap();
    let signature = signature.signature_data.unwrap();
    for (mask, valid) in [
        (None, true),
        (Some(HashingAlgorithm::Sha1), true),
        (Some(HashingAlgorithm::Sha256), false),
    ] {
        let id = &pair.public_key_unique_identifier;
        let call = client.signature_verify(id, b"data".to_vec(), signature.clone());
        let answer = call.parameters(pss(mask)).send().unwrap();
        let says = answer.validity_indicator == Some(ValidityIndicator::Valid.into());
        assert_eq!(says, valid, "{mask:?}");
    }
}

/// A client that says `localhost` may try either first.
#[test]
fn the_servers_are_at_both_addresses_of_localhost() {
    let server = servers::serve(&Certificates::new(), 0);
    for address in ["127.0.0.1", "::1"] {
        // A machine without IPv6 does not have the second.
        if TcpListener::bind((address, 0)).is_ok() {
            TcpStream::connect((address, server.port)).unwrap();
        }
    }
}

/// A client that hangs up before its answers ends its connection, and nothing
/// else: the thread that serves it ends well, which is what is counted.
#[test]
fn a_client_that_hangs_up_is_no_failure() {
    let certificates = Certificates::new();
    let server = servers::serve(&certificates, 0);
    let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
    connector.set_verify(SslVerifyMode::NONE);
    connector
        .set_certificate(&certificates.client.certificate)
        .unwrap();
    connector.set_private_key(&certificates.client.key).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    let mut stream = connector.build().connect("localhost", tcp).unwrap();
    let item = RequestBatchItem::new(Operation::DiscoverVersions, vec![]);
    let message = RequestMessage::new(Version::V2_1, vec![item]);
    let message = ttlv::encode(&message.encode().unwrap()).unwrap();
    stream.write_all(&message.repeat(500)).unwrap();
    // The handshake has ended for the server too: Windows forgets what was not read.
    stream.read_exact(&mut [0]).unwrap();
    drop(stream);
    server.wait_closed(1);
}
