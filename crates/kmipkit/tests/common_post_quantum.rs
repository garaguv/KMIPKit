//! The common tests of post-quantum keys (`post_quantum_...` and `protected_...` of
//! `tests/common/cases.txt`), under the same name in every language
//! (docs/testing.md#the-common-tests).

mod cases;
mod certificates;
mod fake;
mod servers;

use std::sync::{Arc, Mutex};

use cases::{hex, rows};
use fake::Shared;
use kmipkit::client::{Protection, WithAttributes};
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::{KeyPurpose, RegisterRequest};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, KeyFormatType, Mask,
    ProtectionLevel, Tag, ValidityIndicator,
};
use kmipkit::{Client, Error, ErrorKind};

type Usage = CryptographicUsageMask;

fn algorithm(number: &str) -> CryptographicAlgorithm {
    CryptographicAlgorithm::from_value(number.parse().unwrap()).unwrap()
}

fn on(words: &str) -> Client {
    let server = fake::daily::server(words);
    let version = server.versions[0];
    Client::over(Shared(Arc::new(Mutex::new(server))), version)
}

/// A client of the post-quantum server, or none if this machine cannot have it.
fn post_quantum() -> Option<Client> {
    if fake::post_quantum::available() {
        return Some(on("post-quantum"));
    }
    eprintln!("skipped: the program openssl has no ML-DSA or ML-KEM");
    None
}

/// The parameters to sign with `of`.
fn to_sign(of: CryptographicAlgorithm, context: Vec<u8>) -> CryptographicParameters {
    let made = match of.name() {
        name if name.starts_with("Hash-") => {
            CryptographicParameters::hash_ml_dsa(of, context, false)
        }
        name if name.starts_with("SLH-") => CryptographicParameters::slh_dsa(of, context, false),
        _ => CryptographicParameters::ml_dsa(of, context, false),
    };
    made.unwrap()
}

#[test]
fn common_post_quantum_signatures() {
    for row in rows("post_quantum_signatures") {
        let Some(mut client) = post_quantum() else {
            return;
        };
        let pair = client.create_key_pair_of(algorithm(row[0])).unwrap();
        let pair = pair.active().send().unwrap();
        let of = |context: Vec<u8>| to_sign(algorithm(row[1]), context);
        let sign = client.sign(pair.private_key_unique_identifier, b"a text");
        let signed = sign.parameters(of(hex(row[2]))).send().unwrap();
        let signature = signed.signature_data.unwrap();
        let mut changed = signature.clone();
        changed[9] ^= 1;
        for (text, signature, context, valid) in [
            ("a text", &signature, hex(row[2]), true),
            ("a test", &signature, hex(row[2]), false),
            ("a text", &changed, hex(row[2]), false),
            ("a text", &signature, b"other".to_vec(), false),
        ] {
            let public = pair.public_key_unique_identifier.clone();
            let verify = client.signature_verify(public, text.as_bytes(), signature.clone());
            let said = verify.parameters(of(context)).send().unwrap();
            let wanted = match valid {
                true => ValidityIndicator::Valid,
                false => ValidityIndicator::Invalid,
            };
            assert_eq!(
                said.validity_indicator,
                Some(wanted.into()),
                "{row:?} {text}"
            );
        }
    }
}

/// The key derived from a secret.
fn derived(client: &mut Client, secret: Identifier) -> Vec<u8> {
    let info = b"for two".to_vec();
    let call = client.derive_aes_key_hkdf(secret, 256, KeyPurpose::Encrypt, b"", info, None);
    let key = call.unwrap().active().send().unwrap().unique_identifier;
    let object = client.get(key).send().unwrap().object;
    object.key_bytes().unwrap().to_vec()
}

#[test]
fn common_post_quantum_secret_for_two() {
    for row in rows("post_quantum_secret_for_two") {
        if row.last() == Some(&"not_in_fips") && kmipkit::fips_state().in_use {
            continue;
        }
        let Some(mut client) = post_quantum() else {
            return;
        };
        let pair = client.create_key_pair_of(algorithm(row[0])).unwrap();
        let pair = pair.active().send().unwrap();
        let to_derive = |attributes: &mut Vec<Attribute>| {
            attributes.push(Attribute::CryptographicUsageMask(Usage::DERIVE_KEY));
            attributes.push(Attribute::already_active());
        };
        let call = client.encapsulate(pair.public_key_unique_identifier);
        let call = call.with(|request| to_derive(request.attributes.get_or_insert_default()));
        let made = call.send().unwrap();
        assert_eq!(made.data.len().to_string(), row[1]);
        let ours = derived(&mut client, made.unique_identifier);
        let mut changed = made.data.to_vec();
        changed[0] ^= 1;
        for (data, same) in [(made.data.to_vec(), true), (changed, false)] {
            let private = pair.private_key_unique_identifier.clone();
            let call = client.decapsulate(private, data);
            let call = call.with(|request| to_derive(request.attributes.get_or_insert_default()));
            let theirs = match call.send() {
                Ok(opened) => derived(&mut client, opened.unique_identifier),
                Err(Error::Server { .. }) if !same => continue,
                Err(error) => panic!("{error}"),
            };
            assert_eq!(ours == theirs, same, "{row:?}");
        }
    }
}

#[test]
fn common_post_quantum_key_by_its_seed() {
    for row in rows("post_quantum_key_by_its_seed") {
        let Some(mut client) = post_quantum() else {
            return;
        };
        let (of, seed) = (algorithm(row[0]), hex(row[1]));
        let usage = Usage::from_bits(row[2].parse().unwrap());
        let pair = client.create_key_pair_of(of).unwrap().seed(seed.clone());
        let pair = pair.active().send().unwrap();
        let public = client.get(pair.public_key_unique_identifier);
        let public = public
            .key_format(KeyFormatType::X509)
            .send()
            .unwrap()
            .object;
        assert!(
            public.key_bytes().unwrap().ends_with(&hex(row[3])),
            "{row:?}"
        );
        let call = client.register_private_key_seed(of, seed.clone(), usage);
        let registered = call.unwrap().active().send().unwrap().unique_identifier;
        let call = client.import_private_key_seed("seeded", of, seed.clone(), usage);
        let imported = call.unwrap().active().send().unwrap().unique_identifier;
        for id in [pair.private_key_unique_identifier, registered, imported] {
            let taken = client.get_private_key_seed(id).send().unwrap();
            assert_eq!(taken.unwrap().to_vec(), seed);
        }
    }
    let Some(mut client) = post_quantum() else {
        return;
    };
    let mut made = Vec::new();
    for _ in 0..2 {
        let seed: Vec<u8> = (0..48).collect();
        let pair = client
            .create_key_pair_of(algorithm("64"))
            .unwrap()
            .seed(seed);
        let pair = pair.send().unwrap();
        let public = client
            .get(pair.public_key_unique_identifier)
            .send()
            .unwrap();
        let public = public.object.key_bytes().unwrap().to_vec();
        made.push((public, pair.private_key_unique_identifier));
    }
    assert_eq!(made[0].0, made[1].0);
    let taken = client
        .get_private_key_seed(made[0].1.clone())
        .send()
        .unwrap();
    assert!(taken.is_none());
}

fn is_refused<T: std::fmt::Debug>(made: Result<T, Error>, words: &str) {
    let error = made.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidRequest, "{error}");
    let said = format!("{error} {error:?}");
    assert!(said.contains(&words.replace('_', " ")), "{said}");
    // The seeds of these are of the byte 171.
    assert!(
        !said.contains("171, 171") && !said.contains("abab"),
        "{said}"
    );
}

#[test]
fn common_post_quantum_seed_refused() {
    let mut client = on("3.0");
    for row in rows("post_quantum_seed_refused") {
        let (of, seed) = (algorithm(row[1]), vec![171; row[2].parse().unwrap()]);
        let usage = Usage::from_bits(row[3].parse().unwrap());
        if row[0] != "key" {
            let pair = client.create_key_pair_of(of).unwrap().seed(seed.clone());
            is_refused(pair.send(), row[4]);
        }
        if row[0] != "pair" {
            let made = client.register_private_key_seed(of, seed.clone(), usage);
            is_refused(made.map(drop), row[4]);
            let made = client.import_private_key_seed("a", of, seed, usage);
            is_refused(made.map(drop), row[4]);
        }
    }
    let mut client = on("plain");
    let pair = client.create_key_pair_of(CryptographicAlgorithm::MlDsa65);
    is_refused(pair.unwrap().seed(vec![171; 32]).send(), "KMIP 2.1");
    let (of, seed) = (CryptographicAlgorithm::MlDsa65, || vec![171; 32]);
    let made = client.register_private_key_seed(of, seed(), Usage::SIGN);
    is_refused(made.unwrap().send(), "KMIP 2.1");
    let made = client.import_private_key_seed("a", of, seed(), Usage::SIGN);
    is_refused(made.unwrap().send(), "KMIP 2.1");
    is_refused(client.get_private_key_seed("a").send(), "KMIP 2.1");
    let mut client = on("3.0,short-seed");
    let made = client.register_private_key_seed(of, seed(), Usage::SIGN);
    let key = made.unwrap().send().unwrap().unique_identifier;
    let error = client.get_private_key_seed(key).send().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidResponse, "{error}");
    let said = format!("{error} {error:?}");
    assert!(said.contains("has 32 bytes") && !said.contains("171, 171"));
}

#[test]
fn common_protected_for_years() {
    let mut client = on("plain");
    for row in rows("protected_for_years") {
        let years = row[1].parse().unwrap();
        let key = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
        if row[0] == "not" {
            let made = key.protected_for(years, ProtectionLevel::High);
            let words = format!("1 to 136 years, and not for {years}");
            is_refused(made.map(drop), &words);
            continue;
        }
        let level = ProtectionLevel::from_value(row[2].parse().unwrap()).unwrap();
        let key = key.active().protected_for(years, level).unwrap();
        let key = key.send().unwrap().unique_identifier;
        let kept = client.get_protection(key).send().unwrap();
        assert_eq!(kept.period, Some(row[3].parse().unwrap()));
        assert_eq!(kept.level, Some(level.into()));
        assert_eq!(kept.quantum_safe, Some(true));
    }
    // A server that keeps nothing of it is no error: what it kept is told.
    let mut drops = on("drops-protection");
    let key = drops.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
    let key = key.protected_for(13, ProtectionLevel::High).unwrap();
    let key = key.send().unwrap().unique_identifier;
    let kept = drops.get_protection(key).send().unwrap();
    assert_eq!(kept, Protection::default());
    // What it says in another type is not that it does not say it.
    let mut other = on("another-type");
    let key = other.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
    let key = key.protected_for(13, ProtectionLevel::High).unwrap();
    let key = key.send().unwrap().unique_identifier;
    let kept = other.get_protection(key).send().unwrap();
    assert_eq!((kept.period, kept.quantum_safe), (None, Some(true)));
    assert_eq!(kept.level, Some(ProtectionLevel::High.into()));
    assert_eq!(kept.unread, [Tag::ProtectionPeriod]);
    // And a refusal comes as it is.
    let mut refuses = on("refuses-protection");
    let key = refuses.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
    let made = key.protected_for(13, ProtectionLevel::High).unwrap().send();
    let refused = made.unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Server);
    assert!(refused.to_string().contains("not so safe"), "{refused}");
    let key = client.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
    is_refused(key.nist_security_category(5).validate(), "KMIP 2.1");
}

#[test]
fn common_post_quantum_key_in_a_file() {
    for row in rows("post_quantum_key_in_a_file") {
        let Some(mut client) = post_quantum() else {
            return;
        };
        let pair = client.create_key_pair_of(algorithm(row[0])).unwrap();
        let pair = pair.send().unwrap();
        let mut of_public = |id: Identifier, format| {
            let call = client.get(id).key_format(format);
            call.send().unwrap().object
        };
        let whole = of_public(
            pair.public_key_unique_identifier.clone(),
            KeyFormatType::X509,
        );
        let raw = of_public(pair.public_key_unique_identifier, KeyFormatType::Raw);
        assert_ne!(raw.key_bytes(), whole.key_bytes());
        let pem = raw.to_pem().unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        let private = of_public(pair.private_key_unique_identifier, KeyFormatType::Pkcs8);
        let private = private.key_bytes().unwrap().to_vec();

        let usage = |field: &str| Usage::from_bits(field.parse().unwrap());
        let call = client.register_public_key(pem.as_bytes(), usage(row[1]));
        let public = call.unwrap().send().unwrap().unique_identifier;
        let call = client.register_private_key(&private, usage(row[2]), None);
        let private = call.unwrap().send().unwrap().unique_identifier;
        for id in [&public, &private] {
            let says = client.get_attributes(id.clone());
            let says = says.attribute(Tag::CryptographicAlgorithm).send().unwrap();
            let own = Attribute::CryptographicAlgorithm(algorithm(row[0]).into());
            assert!(says.attributes.contains(&own), "{row:?}");
        }
        let stored = client.get(public).key_format(KeyFormatType::X509).send();
        assert_eq!(stored.unwrap().object.key_bytes(), whole.key_bytes());
    }
}

/// What the program `openssl` writes with `arguments`.
fn openssl(arguments: &[&str]) -> Vec<u8> {
    let mut program = std::process::Command::new("openssl");
    let made = program.args(arguments).output().unwrap();
    assert!(made.status.success(), "{arguments:?}");
    made.stdout
}

#[test]
fn a_certificate_of_slh_dsa_is_registered() {
    if !fake::post_quantum::available() {
        return;
    }
    let file = std::env::temp_dir().join(format!("kmipkit-slh-dsa-{}.pem", std::process::id()));
    let name = file.to_str().unwrap();
    openssl(&["genpkey", "-algorithm", "SLH-DSA-SHA2-128f", "-out", name]);
    let certificate = openssl(&["req", "-x509", "-key", name, "-subj", "/CN=a"]);
    std::fs::remove_file(&file).unwrap();
    let made = RegisterRequest::certificate(&certificate, Usage::VERIFY).unwrap();
    let own = CryptographicAlgorithm::SlhDsaSha2_128f.into();
    assert!((made.attributes).contains(&Attribute::CryptographicAlgorithm(own)));
}

/// Every set of the three families, X25519 and X448: the bytes of the public key are
/// read, and written as the `openssl` program writes them.
#[test]
fn the_public_key_of_every_set_is_read_from_its_bytes() {
    use openssl::pkey::PKey;
    let mut of = Vec::new();
    // The two curves are not of FIPS.
    if !kmipkit::fips_state().in_use {
        of.push((CryptographicAlgorithm::X25519, 32));
        of.push((CryptographicAlgorithm::X448, 56));
    }
    if fake::post_quantum::available() {
        let sizes = [
            (57, 800),
            (58, 1184),
            (59, 1568),
            (60, 1312),
            (61, 1952),
            (62, 2592),
            (63, 32),
            (64, 32),
            (65, 48),
            (66, 48),
            (67, 64),
            (68, 64),
            (69, 32),
            (70, 32),
            (71, 48),
            (72, 48),
            (73, 64),
            (74, 64),
        ];
        of.extend(sizes.map(|(number, size)| (algorithm(&number.to_string()), size)));
    }
    for (algorithm, size) in of {
        let private = match algorithm {
            CryptographicAlgorithm::X25519 => PKey::generate_x25519().unwrap(),
            CryptographicAlgorithm::X448 => PKey::generate_x448().unwrap(),
            _ => {
                let made = openssl(&["genpkey", "-algorithm", algorithm.name()]);
                PKey::private_key_from_pem(&made).unwrap()
            }
        };
        let key = &private;
        let der = key.public_key_to_der().unwrap();
        let raw = der[der.len() - size..].to_vec();
        let block = KeyBlock::raw(raw, algorithm, size as i32 * 8);
        let object = ManagedObject::PublicKey(block);
        assert_eq!(object.to_der().unwrap().to_vec(), der, "{algorithm:?}");
        let usage = Usage::VERIFY;
        let public = RegisterRequest::public_key(&der, usage).unwrap();
        let private =
            RegisterRequest::private_key(&private.private_key_to_pkcs8().unwrap(), usage, None)
                .unwrap();
        for made in [public, private] {
            let block = made.object.key_block().unwrap();
            assert_eq!(block.cryptographic_algorithm, Some(algorithm.into()));
        }
    }
}

/// OpenSSL has no file for the public key of a hybrid: the error says of which it is.
#[test]
fn a_public_key_that_cannot_be_read_says_its_algorithm() {
    let hybrid = CryptographicAlgorithm::X25519mlkem768;
    let object = ManagedObject::PublicKey(KeyBlock::raw(vec![7; 1216], hybrid, 9728));
    let said = object.to_der().unwrap_err().to_string();
    assert!(said.contains(hybrid.name()), "{said}");
}
