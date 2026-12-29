//! What the module does for a program that uses it as PKCS#11 says: the
//! `cryptoki` crate, with tokens on fake servers.

#![allow(unsafe_code)] // the environment is changed, before any thread

mod common;

use std::ffi::c_ulong;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

use common::{Kms, certificates, fake, servers as fake_servers};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::rsa::{PkcsMgfType, PkcsPssParams};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeInfo, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, SessionState, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use kmipkit::client::WithAttributes;
use kmipkit::protocol::attributes::{Attribute as Kmip, Name, RevocationReason};
use kmipkit::spec::{CryptographicAlgorithm, Operation, RevocationReasonCode, Tag};
use openssl::hash::{MessageDigest, hash};
use openssl::nid::Nid;

/// The module initialized, and its tokens.
struct World {
    pkcs11: Pkcs11,
    /// `default`: a KMS as KMIP says.
    kms: Kms,
    /// `again`: one that hashes the *Digested Data*.
    again: Kms,
    /// `user`: one that asks for a password.
    user: Kms,
    /// `moody`: one that fails.
    moody: Kms,
    /// `links`: one whose objects are not linked as they should be.
    links: Kms,
    /// `young`: one that leaves *Pre-Active* what it makes.
    young: Kms,
    /// `garbled`: one whose *State* cannot be read.
    garbled: Kms,
    /// `listed`: one with a revocation list, `list.crl`.
    listed: Kms,
    /// `known`: one that is shown an encrypted key and a device.
    known: Kms,
    /// `labels` and `brief`: one whose labels are remembered for an hour by the
    /// first token, and for a second by the other.
    labels: Kms,
    /// `refers`: one of KMIP 3.0 that names its objects by references.
    refers: Kms,
    /// `waiting`: one with one connection, and a second for a search.
    waiting: Kms,
}

fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        let (kms, again, user, moody, links, mut young, garbled, listed, known, labels) = (
            Kms::new("module"),
            Kms::new("module-again"),
            Kms::new("module-user"),
            Kms::new("module-moody"),
            Kms::new("module-links"),
            Kms::new("module-young"),
            Kms::new("module-garbled"),
            Kms::new("module-listed"),
            Kms::new("module-known"),
            Kms::new("module-labels"),
        );
        let (mut refers, waiting) = (Kms::new("module-refers"), Kms::new("module-waiting"));
        refers.server = fake_servers::serve_references(&refers.certificates);
        refers.server.state.lock().unwrap().computes = true;
        young.activates = false;
        again.server.state.lock().unwrap().hashes_digests_again = true;
        revoke_the_server(&listed, true);
        let key = known.certificates.client.encrypted_key_pem();
        std::fs::write(known.directory.join("client.key"), key).unwrap();
        for (file, text) in [("phrase", certificates::KEY_PASSPHRASE), ("device", "hunter2")] {
            let file = known.directory.join(file);
            std::fs::write(&file, text).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let pause = std::time::Duration::from_millis(100);
        let slow = fake_servers::serve_trickling(&kms.certificates, pause);
        let (endless, stuck, paged) = (
            Kms::new("module-endless"),
            Kms::new("module-stuck"),
            Kms::new("module-paged"),
        );
        endless.server.state.lock().unwrap().lists_for_ever = Some(|_| Duration::from_millis(100));
        stuck.server.state.lock().unwrap().lists_for_ever =
            Some(|page| Duration::from_secs(if page > 3 { 60 } else { 0 }));
        let unsure = Kms::new("module-unsure");
        unsure.aes("only", 256);
        unsure.server.state.lock().unwrap().ignores_offset_items = true;
        for key in 0..12 {
            paged.aes(&format!("paged-{key}"), 256);
        }
        let mut state = paged.server.state.lock().unwrap();
        (state.longest_page, state.says_located_items) = (1, false);
        state.attributes_take = Duration::from_millis(100);
        drop(state);
        let paged_settings = paged.settings(paged.server.port);
        // Nobody listens on port 1.
        kms.config(&format!(
            "default: default\nservers:\n  again:\n{}  default:\n{}    pool: 2\n  user:\n{}    username: web\n  down:\n{}    timeout: 2\n  moody:\n{}  links:\n{}  young:\n{}  garbled:\n{}  listed:\n{}    crl-file: '{}'\n    groups: secp384r1\n  known:\n{}    key-passphrase-file: '{}'\n    device-serial-number: serial-1\n    device-password-file: '{}'\n    connection: per-request\n  slow:\n{}    pool: 1\n    pool-wait: 1\n    exchange-timeout: 3\n  labels:\n{}    remember-labels: 3600\n  brief:\n{}    remember-labels: 1\n  endless:\n{}    find-timeout: 2\n  stuck:\n{}    find-timeout: 2\n  hurried:\n{paged_settings}    find-timeout: 1\n  patient:\n{paged_settings}    find-timeout: 60\n  waiting:\n{}    pool: 1\n    find-timeout: 1\n  refers:\n{}  unsure:\n{}",
            again.settings(again.server.port),
            kms.settings(kms.server.port),
            user.settings(user.server.port),
            kms.settings(1),
            moody.settings(moody.server.port),
            links.settings(links.server.port),
            young.settings(young.server.port),
            garbled.settings(garbled.server.port),
            listed.settings(listed.server.port),
            listed.directory.join("list.crl").display(),
            known.settings(known.server.port),
            known.directory.join("phrase").display(),
            known.directory.join("device").display(),
            kms.settings(slow),
            labels.settings(labels.server.port),
            labels.settings(labels.server.port),
            endless.settings(endless.server.port),
            stuck.settings(stuck.server.port),
            waiting.settings(waiting.server.port),
            refers.settings(refers.server.port),
            unsure.settings(unsure.server.port),
        ));
        // SAFETY: every test begins here, and waits until this ends; no other
        // thread reads the environment.
        unsafe {
            std::env::set_var("KMIP_CONFIG", kms.config_file());
            std::env::set_var("KMIPKIT_LOG", "info");
            std::env::set_var("KMIPKIT_LOG_FILE", log_file(&kms));
        }
        let pkcs11 = Pkcs11::new(common::module()).unwrap();
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .unwrap();
        World {
            pkcs11,
            kms,
            again,
            user,
            moody,
            links,
            young,
            garbled,
            listed,
            known,
            labels,
            refers,
            waiting,
        }
    })
}

/// Writes `list.crl`, with the certificate of the KMS in it or not.
fn revoke_the_server(kms: &Kms, revoked: bool) {
    let revoked: &[_] = if revoked {
        &[&kms.certificates.server]
    } else {
        &[]
    };
    let list = kms.certificates.authority.revocation_list(revoked, 30);
    std::fs::write(kms.directory.join("list.crl"), list).unwrap();
}

fn log_file(kms: &Kms) -> std::path::PathBuf {
    kms.config_file().with_extension("log")
}

/// Who has to show what a system runs with reads it in the log.
#[test]
fn the_log_says_which_openssl_it_has() {
    let log = std::fs::read_to_string(log_file(&world().kms)).unwrap();
    let line = log.lines().find(|line| line.contains("FIPS module in use"));
    let line = line.unwrap();
    assert!(line.contains("OpenSSL "), "{line}");
    let fips = std::env::var_os("KMIPKIT_TESTS_FIPS").is_some();
    let said = format!("in use: {fips}; fips=yes by default: {fips}; provider fips: ");
    assert!(line.contains(&said), "{line}");
}

impl World {
    fn slot(&self, label: &str) -> Slot {
        let slots = self.pkcs11.get_slots_with_token().unwrap();
        let mut slots = slots.into_iter();
        slots
            .find(|slot| self.pkcs11.get_token_info(*slot).unwrap().label() == label)
            .unwrap()
    }

    fn session(&self, label: &str) -> Session {
        self.pkcs11.open_ro_session(self.slot(label)).unwrap()
    }
}

fn find(session: &Session, class: ObjectClass, label: &str) -> ObjectHandle {
    let template = [
        Attribute::Class(class),
        Attribute::Label(label.as_bytes().to_vec()),
    ];
    let found = session.find_objects(&template).unwrap();
    assert_eq!(found.len(), 1, "{class} {label}");
    found[0]
}

fn code<T: std::fmt::Debug>(result: Result<T, Error>) -> RvError {
    match result {
        Err(Error::Pkcs11(code, _)) => code,
        other => panic!("not an error of the module: {other:?}"),
    }
}

fn pss(hash: MechanismType, mgf: PkcsMgfType, salt: c_ulong) -> PkcsPssParams {
    PkcsPssParams {
        hash_alg: hash,
        mgf,
        s_len: salt.into(),
    }
}

/// A DigestInfo, as programs make them.
fn digest_info(hash: Nid, hashed: &[u8]) -> Vec<u8> {
    let head = match hash {
        Nid::SHA256 => "3031300d060960864801650304020105000420",
        Nid::SHA512 => "3051300d060960864801650304020305000440",
        _ => unreachable!(),
    };
    let mut all: Vec<u8> = (0..head.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&head[at..at + 2], 16).unwrap())
        .collect();
    all.extend(hashed);
    all
}

#[test]
fn the_tokens_are_the_servers_of_the_file() {
    let world = world();
    let slots = world.pkcs11.get_all_slots().unwrap();
    let labels: Vec<_> = slots
        .iter()
        .map(|slot| {
            let token = world.pkcs11.get_token_info(*slot).unwrap();
            (token.label().to_string(), token.login_required())
        })
        .collect();
    let expected = [
        ("default", false),
        ("again", false),
        ("brief", false),
        ("down", false),
        ("endless", false),
        ("garbled", false),
        ("hurried", false),
        ("known", false),
        ("labels", false),
        ("links", false),
        ("listed", false),
        ("moody", false),
        ("patient", false),
        ("refers", false),
        ("slow", false),
        ("stuck", false),
        ("unsure", false),
        ("user", true),
        ("waiting", false),
        ("young", false),
    ];
    assert_eq!(labels, expected.map(|(label, pin)| (label.into(), pin)));
    let info = world.pkcs11.get_library_info().unwrap();
    assert_eq!(info.cryptoki_version().to_string(), "2.40");
    assert_eq!(info.manufacturer_id(), "KMIPKit");
    // One that is not there is an error of its own, and only when it is used.
    let session = world.session("down");
    assert_eq!(code(session.find_objects(&[])), RvError::DeviceError);
}

#[test]
fn rsa_signs_with_every_mechanism() {
    let world = world();
    let id = world
        .kms
        .pair("rsa-signs", CryptographicAlgorithm::Rsa, 2048);
    let session = world.session("default");
    let private = find(&session, ObjectClass::PRIVATE_KEY, "rsa-signs");
    let public = find(&session, ObjectClass::PUBLIC_KEY, "rsa-signs-public");

    let wanted = [
        AttributeType::Id,
        AttributeType::Sign,
        AttributeType::Modulus,
    ];
    let read = session.get_attributes(private, &wanted).unwrap();
    assert_eq!(read[0], Attribute::Id(id.clone().into_bytes()));
    assert_eq!(read[1], Attribute::Sign(true));
    let modulus = read[2].clone();
    let read = session
        .get_attributes(public, &[AttributeType::Id, AttributeType::Modulus])
        .unwrap();
    assert_eq!(read, [Attribute::Id(id.into_bytes()), modulus]);

    let message = b"a message";
    let sha256 = hash(MessageDigest::sha256(), message).unwrap();
    let sha512 = hash(MessageDigest::sha512(), message).unwrap();
    let mgf256 = PkcsMgfType::MGF1_SHA256;
    let whole = [
        Mechanism::Sha256RsaPkcs,
        Mechanism::Sha384RsaPkcs,
        Mechanism::Sha512RsaPkcs,
        Mechanism::Sha256RsaPkcsPss(pss(MechanismType::SHA256, mgf256, 32)),
        Mechanism::Sha384RsaPkcsPss(pss(MechanismType::SHA384, PkcsMgfType::MGF1_SHA384, 48)),
        Mechanism::Sha512RsaPkcsPss(pss(MechanismType::SHA512, PkcsMgfType::MGF1_SHA512, 0)),
    ];
    let mut all: Vec<_> = whole.iter().map(|one| (one, message.to_vec())).collect();
    let info = Mechanism::RsaPkcs;
    let hashed = Mechanism::RsaPkcsPss(pss(MechanismType::SHA256, mgf256, 32));
    all.push((&info, digest_info(Nid::SHA256, &sha256)));
    all.push((&info, digest_info(Nid::SHA512, &sha512)));
    all.push((&hashed, sha256.to_vec()));
    for (mechanism, data) in &all {
        let signature = session.sign(mechanism, private, data).unwrap();
        assert_eq!(signature.len(), 256);
        session.verify(mechanism, public, data, &signature).unwrap();
        let mut other = data.clone();
        *other.last_mut().unwrap() ^= 1;
        assert_eq!(
            code(session.verify(mechanism, public, &other, &signature)),
            RvError::SignatureInvalid
        );
        // In parts.
        if whole.iter().any(|one| std::ptr::eq(one, *mechanism)) {
            session.sign_init(mechanism, private).unwrap();
            session.sign_update(&data[..3]).unwrap();
            session.sign_update(&data[3..]).unwrap();
            let signature = session.sign_final().unwrap();
            session.verify_init(mechanism, public).unwrap();
            session.verify_update(data).unwrap();
            session.verify_final(&signature).unwrap();
        }
    }
    // What is not a DigestInfo is not signed.
    assert_eq!(
        code(session.sign(&info, private, &sha256)),
        RvError::DataInvalid
    );
}

#[test]
fn curves_sign_with_every_mechanism() {
    let world = world();
    let session = world.session("default");
    for (bits, curve) in [
        (256, Nid::X9_62_PRIME256V1),
        (384, Nid::SECP384R1),
        (521, Nid::SECP521R1),
    ] {
        let name = format!("curve-{bits}");
        world.kms.pair(&name, CryptographicAlgorithm::Ec, bits);
        let private = find(&session, ObjectClass::PRIVATE_KEY, &name);
        let public = find(&session, ObjectClass::PUBLIC_KEY, &format!("{name}-public"));
        let oid = openssl::asn1::Asn1Object::from_str(curve.short_name().unwrap()).unwrap();
        let read = session
            .get_attributes(public, &[AttributeType::EcParams, AttributeType::EcPoint])
            .unwrap();
        let Attribute::EcParams(parameters) = &read[0] else {
            panic!("no curve")
        };
        assert_eq!(parameters[2..], *oid.as_slice());
        let Attribute::EcPoint(point) = &read[1] else {
            panic!("no point")
        };
        // The private key gives the point too: OpenSSL's provider reads it there.
        let of_private = session.get_attributes(private, &[AttributeType::EcPoint]);
        assert_eq!(of_private.unwrap(), read[1..]);
        let size = 2 * (bits as usize).div_ceil(8);
        assert_eq!(point.len(), size + 1 + if bits == 521 { 3 } else { 2 });
        let message = b"a message";
        for mechanism in [
            Mechanism::EcdsaSha256,
            Mechanism::EcdsaSha384,
            Mechanism::EcdsaSha512,
        ] {
            let signature = session.sign(&mechanism, private, message).unwrap();
            assert_eq!(signature.len(), size);
            session
                .verify(&mechanism, public, message, &signature)
                .unwrap();
        }
        let hashed = hash(MessageDigest::sha384(), message).unwrap();
        let signature = session.sign(&Mechanism::Ecdsa, private, &hashed).unwrap();
        session
            .verify(&Mechanism::Ecdsa, public, &hashed, &signature)
            .unwrap();
        assert_eq!(
            code(session.sign(&Mechanism::Ecdsa, private, message)),
            RvError::DataLenRange
        );
        assert_eq!(
            code(session.sign(&Mechanism::Sha256RsaPkcs, private, message)),
            RvError::KeyTypeInconsistent
        );
    }
}

#[test]
fn aes_encrypts_and_decrypts() {
    let world = world();
    let session = world.session("default");
    for bits in [128, 192, 256] {
        let name = format!("aes-{bits}");
        world.kms.aes(&name, bits);
        let key = find(&session, ObjectClass::SECRET_KEY, &name);
        assert_eq!(
            session
                .get_attributes(key, &[AttributeType::ValueLen])
                .unwrap(),
            [Attribute::ValueLen((bits as c_ulong / 8).into())]
        );
        let iv = [7; 16];
        for length in [0, 1, 15, 16, 100] {
            let data = vec![9; length];
            let sealed = session.encrypt(&Mechanism::AesCbcPad(iv), key, &data);
            let sealed = sealed.unwrap();
            assert_eq!(sealed.len(), length + 16 - length % 16);
            let opened = session.decrypt(&Mechanism::AesCbcPad(iv), key, &sealed);
            assert_eq!(opened.unwrap(), data);

            fn gcm(nonce: &mut [u8]) -> Mechanism<'_> {
                let parameters = GcmParams::new(nonce, b"in the clear", 128.into());
                Mechanism::AesGcm(parameters.unwrap())
            }
            let nonce = &mut [3; 12];
            let mut sealed = session.encrypt(&gcm(nonce), key, &data).unwrap();
            assert_eq!(sealed.len(), length + 16);
            assert_eq!(session.decrypt(&gcm(nonce), key, &sealed).unwrap(), data);
            sealed[0] ^= 1;
            assert_eq!(
                code(session.decrypt(&gcm(nonce), key, &sealed)),
                RvError::EncryptedDataInvalid
            );
        }
        let data = [5; 48];
        let mechanism = Mechanism::AesCbc(iv);
        let sealed = session.encrypt(&mechanism, key, &data).unwrap();
        assert_eq!(sealed.len(), 48);
        assert_eq!(session.decrypt(&mechanism, key, &sealed).unwrap(), data);
        assert_eq!(
            code(session.encrypt(&mechanism, key, &data[1..])),
            RvError::DataLenRange
        );
        // In parts: it all comes at the end.
        session.encrypt_init(&mechanism, key).unwrap();
        let mut parts = session.encrypt_update(&data[..20]).unwrap();
        parts.extend(session.encrypt_update(&data[20..]).unwrap());
        parts.extend(session.encrypt_final().unwrap());
        assert_eq!(parts, sealed);
        session.decrypt_init(&mechanism, key).unwrap();
        let mut parts = session.decrypt_update(&sealed).unwrap();
        parts.extend(session.decrypt_final().unwrap());
        assert_eq!(parts, data);
    }
}

#[test]
fn no_secret_is_given_nor_anything_made() {
    let world = world();
    world.kms.aes("stays-aes", 256);
    world.kms.pair("stays", CryptographicAlgorithm::Rsa, 2048);
    let session = world.session("default");
    for (class, name, secret) in [
        (ObjectClass::SECRET_KEY, "stays-aes", AttributeType::Value),
        (
            ObjectClass::PRIVATE_KEY,
            "stays",
            AttributeType::PrivateExponent,
        ),
        (ObjectClass::PRIVATE_KEY, "stays", AttributeType::Prime1),
    ] {
        let key = find(&session, class, name);
        let read = session.get_attribute_info(key, &[secret]).unwrap();
        assert!(matches!(read[0], AttributeInfo::Sensitive), "{read:?}");
        let flags = [AttributeType::Sensitive, AttributeType::Extractable];
        assert_eq!(
            session.get_attributes(key, &flags).unwrap(),
            [Attribute::Sensitive(true), Attribute::Extractable(false)]
        );
        assert_eq!(
            code(session.destroy_object(key)),
            RvError::FunctionNotSupported
        );
    }
    let made = session.generate_key(&Mechanism::AesKeyGen, &[Attribute::ValueLen(32.into())]);
    assert_eq!(code(made), RvError::FunctionNotSupported);
}

#[test]
fn it_gives_random_bytes() {
    let world = world();
    let session = world.session("default");
    // Whoever has no key asks too: it is not of the KMS.
    let one = session.generate_random_vec(1000).unwrap();
    assert_eq!(one.len(), 1000);
    // None of its parts is left as it was, nor is one as another.
    let mut parts: Vec<_> = one.chunks(8).collect();
    parts.push(&[0; 8]);
    parts.sort_unstable();
    parts.dedup();
    assert_eq!(parts.len(), 126);
    assert_eq!(
        code(session.seed_random(&[1; 8])),
        RvError::RandomSeedNotSupported
    );
    let slot = world.slot("default");
    assert!(world.pkcs11.get_token_info(slot).unwrap().rng());
}

#[test]
fn a_certificate_is_tied_to_its_key() {
    let world = world();
    let certificates = &world.kms.certificates;
    let mut client = world.kms.client();
    let identity = &certificates.server;
    let certificate = identity.certificate_pem();
    let id = world
        .kms
        .register("tied", &identity.key_pem(), Some(&certificate));
    let id = Attribute::Id(id.clone().into_bytes());
    let session = world.session("default");
    // Names are unique in a server: each of the three has its own.
    find(&session, ObjectClass::PUBLIC_KEY, "tied-public");
    // By its identifier, the three.
    let found = session.find_objects(std::slice::from_ref(&id)).unwrap();
    assert_eq!(found.len(), 3);
    let certificate = find(&session, ObjectClass::CERTIFICATE, "tied-certificate");
    assert!(found.contains(&certificate));
    let read = session
        .get_attributes(certificate, &[AttributeType::Value, AttributeType::Id])
        .unwrap();
    let der = identity.certificate.to_der().unwrap();
    assert_eq!(read, [Attribute::Value(der.clone()), id]);

    // One registered without a link is known by its public key.
    use kmipkit::protocol::objects::{Certificate, ManagedObject};
    let lone = Certificate::new(kmipkit::spec::CertificateType::X509, der);
    let lone = client.register(ManagedObject::Certificate(lone));
    lone.name("lone").send().unwrap();
    let lone = find(&session, ObjectClass::CERTIFICATE, "lone");
    let read = session.get_attributes(lone, &[AttributeType::Id]).unwrap();
    let key = find(&session, ObjectClass::PRIVATE_KEY, "tied");
    assert_eq!(
        read,
        session.get_attributes(key, &[AttributeType::Id]).unwrap()
    );
}

#[test]
fn links_that_are_wrong_or_missing() {
    use kmipkit::protocol::attributes::Link;
    use kmipkit::protocol::objects::{Certificate, KeyBlock, ManagedObject};
    use kmipkit::spec::{CertificateType, CryptographicUsageMask, KeyFormatType, LinkType};

    let world = world();
    let kms = &world.links;
    let session = world.session("links");
    let mut client = kms.client();
    let asked = |operation: Operation| {
        let state = kms.server.state.lock().unwrap();
        let items = state.received.iter().flat_map(|one| &one.batch_items);
        items.filter(|item| item.operation == operation).count()
    };

    // A private key whose public key is, by its link, another private key: it
    // is left out, and that other one is not asked for.
    let other = kms.pair("other", CryptographicAlgorithm::Ec, 256);
    let link = Link::new(LinkType::PublicKeyLink, other).to_attribute(client.version());
    let identity = &kms.certificates.server;
    let key = openssl::pkey::PKey::private_key_from_pem(&identity.key_pem()).unwrap();
    let block = KeyBlock::new(KeyFormatType::Pkcs8, key.private_key_to_pkcs8().unwrap())
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .cryptographic_length(key.bits() as i32);
    let wrong = client.register(ManagedObject::PrivateKey(block));
    let wrong = wrong.name("wrong").usage(CryptographicUsageMask::SIGN);
    wrong
        .activation_date(0)
        .attribute(link.unwrap())
        .send()
        .unwrap();
    let template = [
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::Label(b"wrong".to_vec()),
    ];
    assert_eq!(session.find_objects(&template).unwrap(), []);
    assert_eq!(asked(Operation::Get), 0);

    // Certificates without links are known by their public key.
    let id = kms.register("tied", &identity.key_pem(), None);
    for name in ["lone-1", "lone-2"] {
        let der = identity.certificate.to_der().unwrap();
        let lone = Certificate::new(CertificateType::X509, der);
        let lone = client.register(ManagedObject::Certificate(lone));
        lone.name(name).send().unwrap();
    }
    // The KMS that is lost while the private keys are looked at has not said
    // that there is none: Locate, Get Attributes and Get come before.
    let template = [
        Attribute::Class(ObjectClass::CERTIFICATE),
        Attribute::Label(b"lone-1".to_vec()),
    ];
    kms.server.lose_after(3, 2);
    assert_eq!(code(session.find_objects(&template)), RvError::DeviceError);
    // The private keys are located once, however many certificates there are.
    let before = asked(Operation::Locate);
    let found = session.find_objects(&template[..1]).unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(asked(Operation::Locate) - before, 2);
    for one in found {
        let read = session.get_attributes(one, &[AttributeType::Id]).unwrap();
        assert_eq!(read, [Attribute::Id(id.clone().into_bytes())]);
    }
}

/// KMIP lets a key that is not yet *Active* do nothing. Its public key is still
/// shown, because programs take from there what they need of the private one. It is
/// as the KMS says each time, though nothing else is asked of it to verify.
#[test]
fn a_public_key_verifies_while_the_kms_lets_it() {
    let world = world();
    let id = world.young.pair("young", CryptographicAlgorithm::Rsa, 2048);
    let mut client = world.young.client();
    client.activate(&*id).send().unwrap();
    let session = world.session("young");
    let private = find(&session, ObjectClass::PRIVATE_KEY, "young");
    let public = find(&session, ObjectClass::PUBLIC_KEY, "young-public");
    let read = session.get_attributes(public, &[AttributeType::Verify]);
    assert_eq!(read.unwrap(), [Attribute::Verify(false)]);
    let mechanism = Mechanism::Sha256RsaPkcs;
    let signature = session.sign(&mechanism, private, b"data").unwrap();
    let verify = || session.verify(&mechanism, public, b"data", &signature);
    assert_eq!(code(verify()), RvError::KeyFunctionNotPermitted);

    let of = Kmip::Name(Name::new("young-public"));
    let found = client.locate().attribute(of).send().unwrap();
    let id = &found.unique_identifiers[0];
    client.activate(id).send().unwrap();
    verify().unwrap();
    let why = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    client.revoke(id, why).send().unwrap();
    verify().unwrap();
    client.destroy(id).send().unwrap();
    assert_eq!(code(verify()), RvError::KeyFunctionNotPermitted);
    // It is there, and the KMS does not say what it lets it do.
    world.young.server.state.lock().unwrap().refuses = vec![Operation::GetAttributes];
    assert_eq!(code(verify()), RvError::KeyFunctionNotPermitted);
}

/// A *State* that cannot be read is not one the KMS does not say: it may be that
/// of a key KMIP lets do nothing.
#[test]
fn a_key_whose_state_cannot_be_read_does_nothing() {
    let world = world();
    world
        .garbled
        .pair("garbled", CryptographicAlgorithm::Rsa, 2048);
    world.garbled.aes("sealed", 256);
    world.garbled.server.state.lock().unwrap().garbles = vec![Tag::State];
    let session = world.session("garbled");
    for class in [ObjectClass::PRIVATE_KEY, ObjectClass::SECRET_KEY] {
        let found = session.find_objects(&[Attribute::Class(class)]).unwrap();
        assert_eq!(found, [], "{class}");
    }
    let public = find(&session, ObjectClass::PUBLIC_KEY, "garbled-public");
    let read = session.get_attributes(public, &[AttributeType::Verify]);
    assert_eq!(read.unwrap(), [Attribute::Verify(false)]);
    assert_eq!(
        code(session.verify(&Mechanism::Sha256RsaPkcs, public, b"data", &[0; 256])),
        RvError::KeyFunctionNotPermitted
    );

    // Nor is a Cryptographic Usage Mask that cannot be read: a verification is
    // made here, and the KMS would not be asked.
    world.garbled.server.state.lock().unwrap().garbles = vec![Tag::CryptographicUsageMask];
    let session = world.session("garbled");
    let public = find(&session, ObjectClass::PUBLIC_KEY, "garbled-public");
    let read = session.get_attributes(public, &[AttributeType::Verify]);
    assert_eq!(read.unwrap(), [Attribute::Verify(false)]);
    assert_eq!(
        code(session.verify(&Mechanism::Sha256RsaPkcs, public, b"data", &[0; 256])),
        RvError::KeyFunctionNotPermitted
    );
    let private = find(&session, ObjectClass::PRIVATE_KEY, "garbled");
    let read = session.get_attributes(private, &[AttributeType::Sign]);
    assert_eq!(read.unwrap(), [Attribute::Sign(false)]);
}

#[test]
fn a_hash_is_made_here() {
    let session = world().session("default");
    let sha384 = hash(MessageDigest::sha384(), b"a message").unwrap();
    let whole = session.digest(&Mechanism::Sha384, b"a message").unwrap();
    assert_eq!(whole, *sha384);
    session.digest_init(&Mechanism::Sha384).unwrap();
    session.digest_update(b"a ").unwrap();
    session.digest_update(b"message").unwrap();
    assert_eq!(session.digest_final().unwrap(), *sha384);
    assert_eq!(
        code(session.digest(&Mechanism::Sha1, b"a message")),
        RvError::MechanismInvalid
    );
}

#[test]
fn what_is_not_there_is_not_found() {
    let world = world();
    let session = world.session("default");
    for template in [
        vec![Attribute::Label(b"nothing".to_vec())],
        vec![Attribute::Label(vec![0xff])],
        vec![Attribute::Id(b"nothing".to_vec())],
        vec![Attribute::Id(vec![0xff])],
        vec![Attribute::Id(Vec::new())],
        vec![Attribute::Class(ObjectClass::DATA)],
    ] {
        assert_eq!(session.find_objects(&template).unwrap(), [], "{template:?}");
    }
}

/// The label and the identifier are those of an object now, though it was seen when it
/// had both.
#[test]
fn a_label_that_an_object_lost_does_not_find_it() {
    let world = world();
    let id = world.kms.aes("before", 256);
    let session = world.session("default");
    let of = |label: &str| {
        [
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::Label(label.as_bytes().to_vec()),
            Attribute::Id(id.clone().into_bytes()),
        ]
    };
    let found = session.find_objects(&of("before")).unwrap();
    assert_eq!(found.len(), 1);
    let name = |name: &str| Kmip::Name(Name::new(name));
    let mut client = world.kms.client();
    let renamed = client.modify_attribute(&*id, name("after"));
    renamed.replacing(name("before")).send().unwrap();
    assert_eq!(session.find_objects(&of("before")).unwrap(), []);
    assert_eq!(session.find_objects(&of("after")).unwrap(), found);
    // Nor is one of another identifier found by its label.
    world.kms.aes("before", 256);
    assert_eq!(session.find_objects(&of("before")).unwrap(), []);
}

/// A server of KMIP 3.0 that names its objects by references takes nothing else back.
#[test]
fn an_object_named_by_a_reference() {
    let world = world();
    let id = world
        .refers
        .pair("signs", CryptographicAlgorithm::Rsa, 2048);
    world.refers.aes("sealed", 256);
    // By its identifier alone, before anything says of which kind it is.
    let id = [Attribute::Id(id.into_bytes())];
    let session = world.session("refers");
    assert_eq!(session.find_objects(&id).unwrap().len(), 2);
    let private = find(&session, ObjectClass::PRIVATE_KEY, "signs");
    let public = find(&session, ObjectClass::PUBLIC_KEY, "signs-public");
    let mechanism = Mechanism::Sha256RsaPkcs;
    let signature = session.sign(&mechanism, private, b"data").unwrap();
    session
        .verify(&mechanism, public, b"data", &signature)
        .unwrap();
    let key = find(&session, ObjectClass::SECRET_KEY, "sealed");
    let cipher = Mechanism::AesCbcPad([7; 16]);
    let sealed = session.encrypt(&cipher, key, b"data").unwrap();
    assert_eq!(session.decrypt(&cipher, key, &sealed).unwrap(), b"data");
}

/// With `remember-labels` the KMS is asked once which key has a label, until the
/// time ends; and never remembered is that no key has it. Without it, each time.
/// How long the steps take changes nothing: an hour does not end meanwhile, and a
/// second always has after a longer wait.
#[test]
fn a_label_is_remembered_for_as_long_as_it_is_told() {
    let world = world();
    let kms = &world.labels;
    let (hour, second) = (world.session("labels"), world.session("brief"));
    let root = [
        Attribute::Class(ObjectClass::SECRET_KEY),
        Attribute::Label(b"root".to_vec()),
    ];
    let find = |session: &Session| session.find_objects(&root).unwrap();
    // How many times it was asked for that label.
    let asked = |kms: &Kms| {
        let root = kmipkit::ttlv::Value::TextString("root".into());
        let named = |field: &kmipkit::ttlv::Ttlv| {
            (field.find(Tag::NameValue)).is_some_and(|name| name.value == root)
        };
        let state = kms.server.state.lock().unwrap();
        let items = state.received.iter().flat_map(|sent| &sent.batch_items);
        items
            .filter(|item| item.operation == Operation::Locate && item.payload.iter().any(named))
            .count()
    };
    assert_eq!(find(&hour), []);
    let first = kms.aes("root", 256);
    let old = find(&hour);
    assert_eq!((old.len(), asked(kms)), (1, 2));
    let old_of_second = find(&second);
    assert_eq!((old_of_second.len(), asked(kms)), (1, 3));
    // Another key has the name now.
    let why = kmipkit::spec::RevocationReasonCode::Superseded;
    let why = kmipkit::protocol::attributes::RevocationReason::new(why);
    kms.client().retire(&*first, why).send().unwrap();
    kms.aes("root", 256);
    assert_eq!((find(&hour), asked(kms)), (old, 3));
    thread::sleep(std::time::Duration::from_millis(1500));
    let new = find(&second);
    assert_eq!((new.len(), asked(kms)), (1, 4));
    assert_ne!(new, old_of_second);

    let session = world.session("default");
    world.kms.aes("root", 256);
    assert_eq!([find(&session).len(), find(&session).len()], [1, 1]);
    assert_eq!(asked(&world.kms), 2);
}

#[test]
fn a_page_at_a_time_is_every_object() {
    let world = world();
    let session = world.session("again");
    let names: Vec<_> = (0..7).map(|n| format!("page-{n}")).collect();
    for name in &names {
        world.again.aes(name, 128);
    }
    world.again.server.state.lock().unwrap().longest_page = 3;
    let class = [Attribute::Class(ObjectClass::SECRET_KEY)];
    let every = || session.find_objects(&class).unwrap().len();
    assert_eq!(every(), names.len());
    // From a server that does not say how many there are.
    world.again.server.state.lock().unwrap().says_located_items = false;
    assert_eq!(every(), names.len());
    // Nor gives each only once.
    world.again.server.state.lock().unwrap().locates_twice = true;
    let found = every();
    world.again.server.state.lock().unwrap().locates_twice = false;
    assert_eq!(found, names.len());
}

/// The KMS gives the same again when it is asked for more, and does not say how many
/// it has: another may have the label, and the list is what there is.
#[test]
fn a_label_that_another_may_have_is_an_error() {
    let session = world().session("unsure");
    let class = Attribute::Class(ObjectClass::SECRET_KEY);
    assert_eq!(
        session
            .find_objects(std::slice::from_ref(&class))
            .unwrap()
            .len(),
        1
    );
    let found = session.find_objects(&[class, Attribute::Label(b"only".to_vec())]);
    assert_eq!(code(found), RvError::DeviceError);
}

#[test]
fn a_signature_of_something_else_is_not_handed_out() {
    let world = world();
    world.again.pair("again", CryptographicAlgorithm::Ec, 256);
    let session = world.session("again");
    let private = find(&session, ObjectClass::PRIVATE_KEY, "again");
    // This server hashes the hash it is given.
    assert_eq!(
        code(session.sign(&Mechanism::Ecdsa, private, &[1; 32])),
        RvError::FunctionFailed
    );
    // A message it signs as it should.
    session
        .sign(&Mechanism::EcdsaSha256, private, &[1; 32])
        .unwrap();
}

#[test]
fn the_pin_is_the_password() {
    let world = world();
    world.user.aes("behind-aes", 256);
    world.user.pair("behind", CryptographicAlgorithm::Rsa, 2048);
    let password = ("web".to_string(), "s3cret".to_string());
    world.user.server.state.lock().unwrap().password = Some(password);
    let session = world.session("user");
    assert_eq!(session.find_objects(&[]).unwrap(), []);
    let login = |pin: &str| session.login(UserType::User, Some(&AuthPin::new(pin.into())));
    assert_eq!(code(login("other")), RvError::PinIncorrect);
    login("s3cret").unwrap();
    assert_eq!(code(login("s3cret")), RvError::UserAlreadyLoggedIn);
    let state = || session.get_session_info().unwrap().session_state();
    assert!(matches!(state(), SessionState::RoUser));
    let key = find(&session, ObjectClass::SECRET_KEY, "behind-aes");
    let mechanism = Mechanism::AesCbcPad([0; 16]);
    session.encrypt(&mechanism, key, b"data").unwrap();
    let private = find(&session, ObjectClass::PRIVATE_KEY, "behind");
    let public = find(&session, ObjectClass::PUBLIC_KEY, "behind-public");
    let sha256 = Mechanism::Sha256RsaPkcs;
    let signature = session.sign(&sha256, private, b"data").unwrap();
    // What is begun, in this session and in another, ends with the login.
    let other = world.session("user");
    session.verify_init(&sha256, public).unwrap();
    other.encrypt_init(&mechanism, key).unwrap();
    other.encrypt_update(b"data").unwrap();
    other.digest_init(&Mechanism::Sha256).unwrap();
    session.logout().unwrap();
    assert!(matches!(state(), SessionState::RoPublic));
    assert_eq!(
        code(session.verify_update(b"data")),
        RvError::OperationNotInitialized
    );
    assert_eq!(
        code(other.encrypt_update(b"data")),
        RvError::OperationNotInitialized
    );
    // But a digest, which has nothing of the KMS.
    other.digest_update(b"data").unwrap();
    other.digest_final().unwrap();
    other.close().unwrap();
    assert_eq!(
        code(session.get_attributes(key, &[AttributeType::Label])),
        RvError::ObjectHandleInvalid
    );
    assert_eq!(
        code(session.encrypt(&mechanism, key, b"data")),
        RvError::UserNotLoggedIn
    );
    // Nor is there a key to verify with, though the KMS is not asked for that.
    assert_eq!(
        code(session.verify(&sha256, public, b"data", &signature)),
        RvError::UserNotLoggedIn
    );
    // A login is of all the sessions of the token, and ends with the last.
    login("s3cret").unwrap();
    session.close().unwrap();
    let session = world.session("user");
    assert_eq!(session.find_objects(&[]).unwrap(), []);
    assert_eq!(
        code(session.login(UserType::So, Some(&AuthPin::new("s3cret".into())))),
        RvError::UserTypeInvalid
    );
}

#[test]
fn an_encrypted_key_and_a_connection_for_each_request() {
    let world = world();
    world.known.aes("known", 256);
    let before = world.known.server.connections.load(Ordering::SeqCst);
    let session = world.session("known");
    find(&session, ObjectClass::SECRET_KEY, "known");
    let made = world.known.server.connections.load(Ordering::SeqCst) - before;
    assert!(made > 1, "{made} connections");
}

/// The only connection is of a thread that waits for a slow KMS: `pool-wait` is
/// how long another waits for it, and `exchange-timeout` how long the first does.
#[test]
fn nobody_waits_longer_than_it_is_told() {
    let world = world();
    let started = std::time::Instant::now();
    let times: Vec<_> = thread::scope(|scope| {
        let find = || {
            let session = world.session("slow");
            assert_eq!(code(session.find_objects(&[])), RvError::DeviceError);
            started.elapsed().as_secs_f32()
        };
        let both = [scope.spawn(find), scope.spawn(find)];
        both.map(|one| one.join().unwrap()).into()
    });
    let (least, most) = (times[0].min(times[1]), times[0].max(times[1]));
    assert!((0.9..2.5).contains(&least), "{times:?}");
    assert!((2.5..20.0).contains(&most), "{times:?}");
}

/// `find-timeout` is of a whole search, however many requests it has and however long
/// each may take: the first of these servers answers all of them, and never ends its
/// list; the second takes a minute for one.
#[test]
fn a_search_ends_when_its_time_does() {
    let world = world();
    for label in ["endless", "stuck"] {
        let session = world.session(label);
        let started = Instant::now();
        // Not the list as far as it had come.
        assert_eq!(code(session.find_objects(&[])), RvError::DeviceError);
        let took = started.elapsed().as_secs_f32();
        assert!((1.9..15.0).contains(&took), "{label}: {took}");
        // The session is free for another.
        let session = world.session(label);
        assert_eq!(code(session.find_objects(&[])), RvError::DeviceError);
    }
    let log = std::fs::read_to_string(log_file(&world.kms)).unwrap();
    for label in ["endless", "stuck"] {
        let line = format!("{label}: the search took the 2 seconds of its find-timeout");
        assert_eq!(log.matches(&line).count(), 2, "{log}");
    }
}

/// Twelve keys, one in each page, and a tenth of a second to read each.
#[test]
fn a_slow_search_ends_well_in_the_time_it_is_given() {
    let world = world();
    let started = Instant::now();
    let session = world.session("hurried");
    assert_eq!(code(session.find_objects(&[])), RvError::DeviceError);
    let found = world.session("patient").find_objects(&[]).unwrap();
    assert_eq!(found.len(), 12);
    assert!(started.elapsed() > Duration::from_secs(2));
}

/// `find-timeout` counts what a search waits for a connection too, though it then has
/// what it looks for without a request.
#[test]
fn a_search_that_waits_too_long_for_a_connection_ends() {
    let world = world();
    let kms = &world.waiting;
    kms.pair("busy", CryptographicAlgorithm::Rsa, 2048);
    let id = [Attribute::Id(kms.aes("seen", 256).into_bytes())];
    let id = [Attribute::Class(ObjectClass::SECRET_KEY), id[0].clone()];
    let session = world.session("waiting");
    let public = find(&session, ObjectClass::PUBLIC_KEY, "busy-public");
    assert_eq!(session.find_objects(&id).unwrap().len(), 1);
    kms.server.state.lock().unwrap().attributes_take = Duration::from_secs(3);
    thread::scope(|scope| {
        // It has the only connection until the KMS answers.
        scope.spawn(|| {
            let session = world.session("waiting");
            let _ = session.verify(&Mechanism::Sha256RsaPkcs, public, b"data", &[0; 256]);
        });
        thread::sleep(Duration::from_millis(500));
        assert_eq!(code(session.find_objects(&id)), RvError::DeviceError);
    });
}

/// The settings of TLS reach the connection, and a new list needs no restart.
#[test]
fn a_revocation_list_is_read_for_each_connection() {
    let world = world();
    world.listed.aes("listed", 256);
    let session = world.session("listed");
    let label = [Attribute::Label(b"listed".to_vec())];
    assert_eq!(code(session.find_objects(&label)), RvError::DeviceError);
    revoke_the_server(&world.listed, false);
    assert_eq!(session.find_objects(&label).unwrap().len(), 1);
}

#[test]
fn threads_share_a_token() {
    let world = world();
    world.kms.pair("threads", CryptographicAlgorithm::Ec, 256);
    let before = world.kms.server.connections.load(Ordering::SeqCst);
    thread::scope(|scope| {
        for thread in 0..8 {
            scope.spawn(move || {
                let session = world.session("default");
                let private = find(&session, ObjectClass::PRIVATE_KEY, "threads");
                let public = find(&session, ObjectClass::PUBLIC_KEY, "threads-public");
                for turn in 0..10 {
                    let data = [thread, turn];
                    let signature = session.sign(&Mechanism::EcdsaSha256, private, &data);
                    session
                        .verify(&Mechanism::EcdsaSha256, public, &data, &signature.unwrap())
                        .unwrap();
                }
            });
        }
    });
    // Its `pool` is 2; the others are of tests that run meanwhile.
    let made = world.kms.server.connections.load(Ordering::SeqCst) - before;
    assert!(made < 40, "{made} connections");
}

#[test]
fn a_kms_that_fails() {
    // One of its own: what fails is not only for this test.
    let world = world();
    let kms = &world.moody;
    let id = kms.pair("moody", CryptographicAlgorithm::Ec, 256);
    let session = world.session("moody");
    let private = find(&session, ObjectClass::PRIVATE_KEY, "moody");
    let sign = || session.sign(&Mechanism::EcdsaSha256, private, b"data");
    // A connection that was lost is made again.
    kms.server.lose(1);
    sign().unwrap();
    kms.server.lose(2);
    assert_eq!(code(sign()), RvError::DeviceError);

    let refuse = |what: Vec<Operation>| kms.server.state.lock().unwrap().refuses = what;
    refuse(vec![Operation::Sign]);
    assert_eq!(code(sign()), RvError::KeyFunctionNotPermitted);
    refuse(Vec::new());
    sign().unwrap();
    // The key is read once: the server says no when it is used.
    let why = kmipkit::spec::RevocationReasonCode::KeyCompromise;
    let why = kmipkit::protocol::attributes::RevocationReason::new(why);
    kms.client().revoke(&*id, why).send().unwrap();
    assert_eq!(code(sign()), RvError::KeyFunctionNotPermitted);

    // What it encrypts with an IV that is not the one given is of no use.
    kms.aes("moody-aes", 256);
    let key = find(&session, ObjectClass::SECRET_KEY, "moody-aes");
    kms.server.state.lock().unwrap().own_iv = Some(vec![9; 16]);
    let encrypt = |iv| session.encrypt(&Mechanism::AesCbcPad(iv), key, b"data");
    encrypt([9; 16]).unwrap();
    assert_eq!(code(encrypt([7; 16])), RvError::FunctionFailed);
}

/// What OpenSSL refuses to check, as its FIPS provider does, is refused when the
/// operation begins, with a code that says it, and is not in the mechanism's sizes.
#[test]
fn what_openssl_refuses_is_said_when_it_begins() {
    use common::fips;
    use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
    use kmipkit::spec::{CryptographicUsageMask, KeyFormatType};
    use openssl::bn::BigNum;
    use openssl::rsa::Rsa;

    let world = world();
    let session = world.session("default");
    let mut client = world.kms.client();
    // Numbers of that length, of which nobody has the private key.
    let mut public = |bits: usize| {
        let modulus = BigNum::from_slice(&vec![0xc5; bits / 8]).unwrap();
        let key = Rsa::from_public_components(modulus, BigNum::from_u32(65537).unwrap());
        let der = key.unwrap().public_key_to_der().unwrap();
        let block = KeyBlock::new(KeyFormatType::X509, der)
            .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
            .cryptographic_length(bits as i32);
        let name = format!("only-public-{bits}");
        let call = client.register(ManagedObject::PublicKey(block)).name(&name);
        let call = call
            .usage(CryptographicUsageMask::VERIFY)
            .activation_date(0);
        call.send().unwrap();
        find(&session, ObjectClass::PUBLIC_KEY, &name)
    };
    let (small, least, usual) = (public(512), public(1024), public(2048));

    let salted =
        Mechanism::Sha256RsaPkcsPss(pss(MechanismType::SHA256, PkcsMgfType::MGF1_SHA256, 32));
    for mechanism in [Mechanism::RsaPkcs, Mechanism::Sha256RsaPkcs, salted] {
        let begins = |key| session.verify_init(&mechanism, key);
        match fips::refuses("a key of RSA of 512 bits") {
            true => assert_eq!(code(begins(small)), RvError::KeySizeRange),
            false => begins(small).unwrap(),
        }
        // One that began is on until it ends; any answer ends it.
        let _ = session.verify_final(&[0; 64]);

        let info = world
            .pkcs11
            .get_mechanism_info(world.slot("default"), mechanism.mechanism_type());
        let begun = begins(least);
        let _ = session.verify_final(&[0; 128]);
        match info.unwrap().min_key_size() {
            1024 => begun.unwrap(),
            2048 => assert_eq!(code(begun), RvError::KeySizeRange),
            other => panic!("{other}"),
        }
        begins(usual).unwrap();
        let _ = session.verify_final(&[0; 256]);
    }
}
